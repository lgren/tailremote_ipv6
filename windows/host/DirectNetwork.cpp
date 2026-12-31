#include "DirectNetwork.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "SmallContainers.h"
#include "Tailnet.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace tv {
namespace {

inline std::string wideToUtf8(std::wstring_view w) { return i18n::toUtf8(w); }

std::string toLower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool parseIPv4(const std::string& ip, std::array<int, 4>& out) {
    int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (std::sscanf(ip.c_str(), "%d.%d.%d.%d%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return false;
    out = {a, b, c, d};
    return true;
}

std::string stripBracketsAndZone(std::string_view raw) {
    std::string value(raw);
    if (value.size() >= 2 && value.front() == '[' && value.back() == ']') {
        value = value.substr(1, value.size() - 2);
    }
    const auto pct = value.find('%');
    if (pct != std::string::npos) value.resize(pct);
    return value;
}

bool parseIPv6(std::string_view ip, std::array<uint8_t, 16>& out) {
    const std::string value = stripBracketsAndZone(ip);
    if (value.empty()) return false;
    in6_addr addr{};
    if (InetPtonA(AF_INET6, value.c_str(), &addr) != 1) return false;
    std::memcpy(out.data(), &addr, 16);
    return true;
}

bool isTailscaleIPv6(const std::array<uint8_t, 16>& b) {
    /* Tailscale IPv6 ULA range: fd7a:115c:a1e0::/48 */
    return b[0] == 0xfdu && b[1] == 0x7au && b[2] == 0x11u &&
           b[3] == 0x5cu && b[4] == 0xa1u && b[5] == 0xe0u;
}

bool isUniqueLocalIPv6(const std::array<uint8_t, 16>& b) {
    return (b[0] & 0xfeu) == 0xfcu;
}

bool isGlobalUnicastIPv6(const std::array<uint8_t, 16>& b) {
    return (b[0] & 0xe0u) == 0x20u;
}

std::string stripPort(const std::string& authority) {
    if (authority.empty()) return {};
    if (authority.front() == '[') {
        auto end = authority.find(']');
        return end != std::string::npos ? authority.substr(1, end - 1) : authority;
    }
    auto colon = authority.rfind(':');
    return colon != std::string::npos ? authority.substr(0, colon) : authority;
}

std::string classifyInterface(const std::string& ip, const std::string& friendlyName, ULONG ifType) {
    std::array<int, 4> parts{};
    const auto lowerName = toLower(friendlyName);
    const bool looksVpn = ifType == IF_TYPE_TUNNEL ||
                          lowerName.find("tailscale") != std::string::npos ||
                          lowerName.find("wireguard") != std::string::npos ||
                          lowerName.find("zerotier") != std::string::npos ||
                          lowerName.find("vpn") != std::string::npos ||
                          lowerName.starts_with("utun") ||
                          lowerName.starts_with("wg") ||
                          lowerName.starts_with("zt");
    const bool physical = ifType == IF_TYPE_ETHERNET_CSMACD || ifType == IF_TYPE_IEEE80211;
    if (parseIPv4(ip, parts)) {
        if (parts[0] == 100 && parts[1] >= 64 && parts[1] <= 127) return "VPN";
        if (looksVpn) return "VPN";
        if (parts[0] == 192 && parts[1] == 168) return "LAN";
        if (parts[0] == 10 || (parts[0] == 172 && parts[1] >= 16 && parts[1] <= 31)) {
            if (physical) return "LAN";
            return "Private";
        }
    }
    std::array<uint8_t, 16> v6{};
    if (parseIPv6(ip, v6)) {
        if (isTailscaleIPv6(v6)) return "VPN";
        if (looksVpn) return "VPN";
        if (isUniqueLocalIPv6(v6)) return physical ? "LAN" : "Private";
        if (isGlobalUnicastIPv6(v6) && physical) return "LAN";
    }
    return friendlyName.empty() ? "Network" : friendlyName;
}

} // namespace

bool isLinkLocalDirectIPv4(std::string_view ip) {
    return ip.starts_with("169.254.");
}

bool isExcludedDirectIPv4(std::string_view ip) {
    return ip.starts_with("127.") ||
           isLinkLocalDirectIPv4(ip) ||
           ip.starts_with("198.18.") ||
           ip.starts_with("198.19.");
}

bool isLinkLocalDirectIPv6(std::string_view ip) {
    std::array<uint8_t, 16> b{};
    if (!parseIPv6(ip, b)) return false;
    /* fe80::/10 */
    return b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u;
}

bool isExcludedDirectIPv6(std::string_view ip) {
    std::array<uint8_t, 16> b{};
    if (!parseIPv6(ip, b)) return true;
    /* Unspecified (::) and loopback (::1) */
    static constexpr uint8_t zero[16]{};
    if (std::memcmp(b.data(), zero, 16) == 0) return true;
    static constexpr uint8_t loopback[16]{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (std::memcmp(b.data(), loopback, 16) == 0) return true;
    /* IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) */
    bool first10Zero = true;
    for (int i = 0; i < 10; ++i) if (b[i] != 0) { first10Zero = false; break; }
    if (first10Zero && b[10] == 0xffu && b[11] == 0xffu) return true;
    if (first10Zero) return true;
    /* Link-local fe80::/10 */
    if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u) return true;
    /* Multicast ff00::/8 */
    if (b[0] == 0xffu) return true;
    /* Deprecated site-local fec0::/10 */
    if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0xc0u) return true;
    return false;
}

int directInterfaceRank(const DirectInterface& item, uint32_t ifType, bool isHardware, bool hasGateway) {
    const bool physicalLan = isHardware &&
                             (ifType == IF_TYPE_ETHERNET_CSMACD || ifType == IF_TYPE_IEEE80211);
    if (item.label.starts_with("LAN")) {
        if (physicalLan) return hasGateway ? 0 : 1;
        return hasGateway ? 2 : 3;
    }
    if (item.label.starts_with("VPN")) return 4;
    if (item.label.starts_with("Private")) return 5;
    return 6;
}

bool isValidDirectPort(int port) {
    return port >= 1024 && port <= 65535 && port != 7443 && port != 17581;
}

static constexpr char kCrockfordAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static constexpr size_t kShortDirectTokenLen = 6;

std::string generateDirectToken(std::string* err) {
    uint8_t bytes[kShortDirectTokenLen]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        if (err) *err = "Failed to generate random token";
        return {};
    }
    std::string out;
    out.reserve(kShortDirectTokenLen);
    for (uint8_t b : bytes) {
        out.push_back(kCrockfordAlphabet[b & 31]);
    }
    return out;
}

bool isShortDirectToken(std::string_view token) {
    if (token.size() != kShortDirectTokenLen) return false;
    for (char c : token) {
        bool found = false;
        for (size_t i = 0; i < 32; ++i) {
            if (kCrockfordAlphabet[i] == c) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

bool isValidDirectPassword(std::string_view password) {
    if (password.empty() || password.size() > 64) return false;
    for (unsigned char c : password) {
        if (std::isalnum(c)) continue;
        if (std::strchr("-._~!@$%^&*+=:", static_cast<int>(c)) != nullptr) continue;
        return false;
    }
    return true;
}

static std::string urlEncodePath(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() + 8);
    for (unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

bool isValidDirectCustomAddress(std::string_view address) {
    if (address.empty() || address.size() > 253) return false;
    for (unsigned char c : address) {
        if (c <= 0x20 || c >= 0x7F) return false;
        if (c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' || c == '%' || c == '[' || c == ']') {
            /* Bracketed IPv6 literals are accepted below; check those before rejecting brackets. */
            if (c != '[' && c != ']') return false;
        }
    }
    std::string value(address);
    if (value.size() >= 2 && value.front() == '[' && value.back() == ']') {
        in6_addr parsed{};
        std::string inner = value.substr(1, value.size() - 2);
        return InetPtonA(AF_INET6, inner.c_str(), &parsed) == 1;
    }
    if (value.front() == '[' || value.back() == ']') return false;
    in_addr v4{};
    if (InetPtonA(AF_INET, value.c_str(), &v4) == 1) return true;
    in6_addr v6{};
    if (value.find(':') != std::string::npos) return InetPtonA(AF_INET6, value.c_str(), &v6) == 1;
    size_t labelStart = 0;
    for (size_t i = 0; i <= value.size(); ++i) {
        if (i == value.size() || value[i] == '.') {
            size_t len = i - labelStart;
            if (len == 0 || len > 63) return false;
            if (value[labelStart] == '-' || value[i - 1] == '-') return false;
            labelStart = i + 1;
        } else if (!std::isalnum(static_cast<unsigned char>(value[i])) && value[i] != '-') {
            return false;
        }
    }
    return true;
}

std::string normalizeShortDirectCandidate(std::string_view candidate) {
    std::string out;
    out.reserve(candidate.size());
    for (unsigned char raw : candidate) {
        if (raw == ' ' || raw == '\t' || raw == '\r' || raw == '\n' || raw == '-') continue;
        unsigned char c = raw;
        if (c >= 'a' && c <= 'z') c = static_cast<unsigned char>(c - 32);
        if (c == 'O') c = '0';
        else if (c == 'I' || c == 'L') c = '1';
        out.push_back(static_cast<char>(c));
    }
    return out;
}

bool directTokenMatches(std::string_view candidate, std::string_view expected) {
    if (isShortDirectToken(expected)) {
        return constantTimeEqual(normalizeShortDirectCandidate(candidate), expected);
    }
    return constantTimeEqual(candidate, expected);
}

bool constantTimeEqual(std::string_view a, std::string_view b) {
    if (a.empty() || a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

DirectConfig parseDirectConfig(JsonVal root, bool tailscaleInstalled) {
    DirectConfig cfg;
    auto sub = root["directNetwork"];
    if (!sub.isObject()) {
        cfg.enabled = !tailscaleInstalled;
        return cfg;
    }
    cfg.ipv6 = sub.boolean("ipv6", false);
    cfg.http = sub.boolean("http", true);
    cfg.https = sub.boolean("https", false);
    if (!sub["enabled"].isBool()) {
        cfg.enabled = !tailscaleInstalled;
        return cfg;
    }
    cfg.enabled = sub.boolean("enabled", false);
    int port = sub.i32("port", int(DirectConfig::kDefaultPort));
    cfg.port = isValidDirectPort(port) ? static_cast<uint16_t>(port) : DirectConfig::kDefaultPort;
    int httpsPort = sub.i32("httpsPort", int(DirectConfig::kDefaultHttpsPort));
    cfg.httpsPort = isValidDirectPort(httpsPort) ? static_cast<uint16_t>(httpsPort) : DirectConfig::kDefaultHttpsPort;
    if (cfg.port == cfg.httpsPort) {
        cfg.httpsPort = cfg.port == DirectConfig::kDefaultHttpsPort ? DirectConfig::kDefaultPort
                                                                    : DirectConfig::kDefaultHttpsPort;
    }
    if (!cfg.http && !cfg.https) cfg.http = true;
    cfg.token = sub.str("token");
    cfg.password = sub.str("password");
    if (!cfg.password.empty() && !isValidDirectPassword(cfg.password)) cfg.password.clear();
    cfg.customAddress = sub.str("customAddress");
    if (!cfg.customAddress.empty() && !isValidDirectCustomAddress(cfg.customAddress)) cfg.customAddress.clear();
    return cfg;
}

DirectConfig loadDirectConfig() {
    auto doc = settings::read();
    return parseDirectConfig(doc.root(), isTailscaleInstalled());
}

bool saveDirectConfig(const DirectConfig& cfg, std::string* err) {
    return settings::update([&](MutJsonVal root) {
        auto sub = root.addObj("directNetwork");
        sub.set("enabled", cfg.enabled)
           .set("ipv6", cfg.ipv6)
           .set("http", cfg.http)
           .set("https", cfg.https)
           .set("port", cfg.port)
           .set("httpsPort", cfg.httpsPort)
           .set("token", cfg.token)
           .set("password", cfg.password)
           .set("customAddress", cfg.customAddress);
    }, err);
}

namespace {

struct DirectInterfaceLists {
    std::vector<DirectInterface> active;
    std::vector<DirectInterface> linkLocal;
};

DirectInterfaceLists enumerateDirectInterfaces(bool collectLinkLocal) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG size = 16384;
    std::vector<uint8_t> buf(size);
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                     reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                   reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    }
    if (ret != NO_ERROR) return {};

    struct Ranked {
        DirectInterface iface;
        int rank;
    };
    std::vector<Ranked> items;
    std::vector<Ranked> linkLocalItems;
    std::vector<std::string> seen;

    for (auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
         adapter != nullptr;
         adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) continue;
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        const bool hasGateway = adapter->FirstGatewayAddress != nullptr;
        bool isHardware = false;
        if (adapter->IfType == IF_TYPE_ETHERNET_CSMACD || adapter->IfType == IF_TYPE_IEEE80211) {
            MIB_IF_ROW2 row{};
            row.InterfaceLuid = adapter->Luid;
            if (GetIfEntry2(&row) == NO_ERROR) {
                isHardware = row.InterfaceAndOperStatusFlags.HardwareInterface != 0;
            }
        }

        std::string friendly = adapter->FriendlyName ? wideToUtf8(adapter->FriendlyName) : "";
        for (auto* ua = adapter->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            const int family = ua->Address.lpSockaddr->sa_family;
            if (family == AF_INET) {
                auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                char ipBuf[INET_ADDRSTRLEN]{};
                if (!InetNtopA(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) continue;
                std::string ip(ipBuf);
                const bool linkLocal = isLinkLocalDirectIPv4(ip);
                if (!linkLocal && isExcludedDirectIPv4(ip)) continue;
                if (linkLocal && !collectLinkLocal) continue;
                if (!insertUnique(seen, ip)) continue;

                std::string kind = classifyInterface(ip, friendly, adapter->IfType);
                DirectInterface entry{friendly.empty() ? ip : friendly, ip, kind + " \xC2\xB7 " + ip};
                if (linkLocal) {
                    const bool physical = isHardware &&
                        (adapter->IfType == IF_TYPE_ETHERNET_CSMACD || adapter->IfType == IF_TYPE_IEEE80211);
                    linkLocalItems.push_back({std::move(entry), physical ? 0 : 1});
                } else {
                    int rank = directInterfaceRank(entry, adapter->IfType, isHardware, hasGateway);
                    items.push_back({std::move(entry), rank});
                }
            } else if (family == AF_INET6) {
                if (ua->DadState != IpDadStatePreferred) continue;
                auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ua->Address.lpSockaddr);
                char ipBuf[INET6_ADDRSTRLEN]{};
                if (!InetNtopA(AF_INET6, &sin6->sin6_addr, ipBuf, sizeof(ipBuf))) continue;
                std::string ip(ipBuf);
                if (isExcludedDirectIPv6(ip)) continue;
                if (!insertUnique(seen, ip)) continue;

                std::string kind = classifyInterface(ip, friendly, adapter->IfType);
                DirectInterface entry{friendly.empty() ? ip : friendly, ip, kind + " \xC2\xB7 " + ip};
                int rank = directInterfaceRank(entry, adapter->IfType, isHardware, hasGateway);
                items.push_back({std::move(entry), rank});
            }
        }
    }

    auto sortRanked = [](std::vector<Ranked>& list) {
        insertionSort(list.begin(), list.end(), [](const Ranked& a, const Ranked& b) {
            if (a.rank != b.rank) return a.rank < b.rank;
            if (a.iface.name != b.iface.name) return a.iface.name < b.iface.name;
            return a.iface.address < b.iface.address;
        });
    };
    sortRanked(items);
    sortRanked(linkLocalItems);

    DirectInterfaceLists out;
    out.active.reserve(items.size());
    for (auto& item : items) out.active.push_back(std::move(item.iface));
    out.linkLocal.reserve(linkLocalItems.size());
    for (auto& item : linkLocalItems) out.linkLocal.push_back(std::move(item.iface));
    return out;
}

} // namespace

std::vector<DirectInterface> listDirectInterfaces() {
    return enumerateDirectInterfaces(false).active;
}

std::string normalizeMappedIPv4(const std::string& raw) {
    std::string value = raw;
    if (value.size() >= 2 && value.front() == '[' && value.back() == ']') {
        value = value.substr(1, value.size() - 2);
    }
    const auto pct = value.find('%');
    if (pct != std::string::npos) value.resize(pct);
    in6_addr v6{};
    if (InetPtonA(AF_INET6, value.c_str(), &v6) != 1) return value;
    const uint8_t* b = reinterpret_cast<const uint8_t*>(&v6);
    bool mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) { mapped = false; break; }
    }
    if (!mapped || b[10] != 0xffu || b[11] != 0xffu) return value;
    in_addr v4{};
    std::memcpy(&v4, b + 12, 4);
    char buf[INET_ADDRSTRLEN]{};
    if (!InetNtopA(AF_INET, &v4, buf, sizeof(buf))) return value;
    return std::string(buf);
}

namespace {

bool directAddressEqual(const std::string& a, const std::string& b) {
    if (a == b) return true;
    std::array<int, 4> p4a{}, p4b{};
    if (parseIPv4(a, p4a) && parseIPv4(b, p4b)) return p4a == p4b;
    std::array<uint8_t, 16> p6a{}, p6b{};
    if (parseIPv6(a, p6a) && parseIPv6(b, p6b)) return p6a == p6b;
    return false;
}

bool isIPv6Literal(std::string_view ip) {
    std::array<uint8_t, 16> b{};
    return parseIPv6(ip, b);
}

std::string directURLHost(const std::string& ip) {
    if (ip.empty() || ip.front() == '[' || ip.find(':') == std::string::npos) return ip;
    return "[" + ip + "]";
}

} // namespace

std::string resolveDirectHostIP(const std::string& hostHeader,
                                const std::string& clientIP,
                                const std::vector<DirectInterface>& active,
                                const std::vector<DirectInterface>& linkLocal) {
    if (active.empty() && linkLocal.empty()) return {};

    if (!hostHeader.empty()) {
        std::string host = normalizeMappedIPv4(stripPort(hostHeader));
        for (const auto& iface : active) {
            if (directAddressEqual(iface.address, host)) return iface.address;
        }
        if (isLinkLocalDirectIPv4(host)) {
            for (const auto& iface : linkLocal) {
                if (directAddressEqual(iface.address, host)) return iface.address;
            }
        }
    }
    const std::string normalizedClient = clientIP.empty() ? std::string{} : normalizeMappedIPv4(clientIP);
    std::array<int, 4> clientParts{};
    if (!normalizedClient.empty() && parseIPv4(normalizedClient, clientParts)) {
        const bool clientLinkLocal = (clientParts[0] == 169 && clientParts[1] == 254);
        const auto& pool = clientLinkLocal ? linkLocal : active;
        if (!pool.empty()) {
            std::string prefix24 = std::to_string(clientParts[0]) + "." +
                                   std::to_string(clientParts[1]) + "." +
                                   std::to_string(clientParts[2]) + ".";
            for (const auto& iface : pool) {
                if (iface.address.starts_with(prefix24)) return iface.address;
            }
            std::string prefix16 = std::to_string(clientParts[0]) + "." +
                                   std::to_string(clientParts[1]) + ".";
            for (const auto& iface : pool) {
                if (iface.address.starts_with(prefix16)) return iface.address;
            }
        }
        for (const auto& iface : active) {
            if (!isIPv6Literal(iface.address)) return iface.address;
        }
    }
    std::array<uint8_t, 16> client6{};
    if (!normalizedClient.empty() && parseIPv6(normalizedClient, client6)) {
        for (const auto& iface : active) {
            std::array<uint8_t, 16> iface6{};
            if (!parseIPv6(iface.address, iface6)) continue;
            if (std::memcmp(iface6.data(), client6.data(), 8) == 0) return iface.address;
        }
        for (const auto& iface : active) {
            if (isIPv6Literal(iface.address)) return iface.address;
        }
    }
    return active.empty() ? std::string{} : active.front().address;
}

std::string resolveDirectHostIP(const std::string& hostHeader, const std::string& clientIP) {
    return resolveDirectHostIP(hostHeader, clientIP, true);
}

std::string resolveDirectHostIP(const std::string& hostHeader, const std::string& clientIP, bool allowIPv6) {
    auto lists = enumerateDirectInterfaces(true);
    if (!allowIPv6) {
        std::erase_if(lists.active, [](const DirectInterface& iface) {
            return iface.address.find(':') != std::string::npos;
        });
    }
    return resolveDirectHostIP(hostHeader, clientIP, lists.active, lists.linkLocal);
}

std::string directBaseURL(const std::string& ip, uint16_t port, bool https) {
    return std::string(https ? "https://" : "http://") + directURLHost(ip) + ":" + std::to_string(port);
}

std::string directShareURL(const std::string& ip, uint16_t port, const std::string& token, bool https) {
    const std::string authority = directURLHost(ip) + ":" + std::to_string(port);
    return std::string(https ? "https://" : "http://") + authority + "/t/" + urlEncodePath(token);
}

std::string directQRURL(const std::string& ip, uint16_t port, const std::string& token, bool https) {
    const std::string scheme = https ? "HTTPS://" : "HTTP://";
    if (isShortDirectToken(token)) {
        return scheme + directURLHost(ip) + ":" + std::to_string(port) + "/T/" + token;
    }
    return scheme + directURLHost(ip) + ":" + std::to_string(port) + "/t/" + urlEncodePath(token);
}

void writeDirectStatus(MutJsonVal payload, const DirectConfig& cfg, const std::string& error, bool includeToken) {
    auto ifaces = listDirectInterfaces();
    const bool useHttps = cfg.https;
    const uint16_t urlPort = useHttps ? cfg.httpsPort : cfg.port;
    payload.set("enabled", cfg.enabled)
           .set("ipv6", cfg.ipv6)
           .set("http", cfg.http)
           .set("https", cfg.https)
           .set("port", cfg.port)
           .set("httpsPort", cfg.httpsPort);
    auto addresses = payload.addArr("addresses");
    std::vector<std::string> shareUrls;
    auto addAddressRow = [&](const std::string& interfaceName, const std::string& address, const std::string& label) {
        auto row = addresses.pushObj();
        row.set("interface", interfaceName)
           .set("address", address)
           .set("label", label)
           .set("url", directBaseURL(address, urlPort, useHttps));
        if (includeToken && !cfg.token.empty()) {
            auto share = directShareURL(address, urlPort, cfg.token, useHttps);
            row.set("shareUrl", share);
            row.set("qrUrl", directQRURL(address, urlPort, cfg.token, useHttps));
            shareUrls.push_back(std::move(share));
        }
    };
    if (!cfg.customAddress.empty()) {
        addAddressRow("Custom", cfg.customAddress, "自定义 \xC2\xB7 " + cfg.customAddress);
    }
    for (const auto& iface : ifaces) {
        if (!cfg.ipv6 && iface.address.find(':') != std::string::npos) continue;
        if (!cfg.customAddress.empty() && iface.address == cfg.customAddress) continue;
        addAddressRow(iface.name, iface.address, iface.label);
    }
    if (!error.empty()) payload.set("error", error);
    if (includeToken) {
        payload.set("token", cfg.token);
        payload.set("password", cfg.password);
        payload.set("customAddress", cfg.customAddress);
        if (!cfg.token.empty()) {
            auto urls = payload.addArr("urls");
            for (const auto& u : shareUrls) urls.push(u);
        }
    }
}

MutJsonDoc directStatusDoc(const DirectConfig& cfg, const std::string& error, bool includeToken) {
    auto doc = MutJsonDoc::object();
    writeDirectStatus(doc.root(), cfg, error, includeToken);
    return doc;
}

} // namespace tv
