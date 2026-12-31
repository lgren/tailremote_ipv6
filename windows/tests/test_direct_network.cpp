#include "DirectNetwork.h"
#include "mdns/DirectMdns.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <winsock2.h>
#include <windns.h>
#include <aclapi.h>
#include <sddl.h>
#include <atomic>
#include <cstdio>
#include <string>

using namespace tv;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int main() {
    // 1. Excluded IPv4 ranges (loopback, link-local, RFC 2544 benchmark/proxy TUN 198.18.0.0/15)
    CHECK(isExcludedDirectIPv4("127.0.0.1"));
    CHECK(isExcludedDirectIPv4("169.254.1.2"));
    CHECK(isExcludedDirectIPv4("198.18.0.1"));
    CHECK(isExcludedDirectIPv4("198.19.255.254"));

    CHECK(!isExcludedDirectIPv4("198.17.255.254"));
    CHECK(!isExcludedDirectIPv4("198.20.0.1"));
    CHECK(!isExcludedDirectIPv4("198.180.1.1"));
    CHECK(!isExcludedDirectIPv4("192.168.1.10"));
    CHECK(!isExcludedDirectIPv4("100.64.0.1"));

    // 2. Link-local IPv4 host resolution (RFC 3927 169.254.0.0/16)
    CHECK(isLinkLocalDirectIPv4("169.254.1.2"));
    CHECK(!isLinkLocalDirectIPv4("192.168.1.2"));

    // 2b. IPv6 exclusions and URL host formatting
    CHECK(isExcludedDirectIPv6("::1"));
    CHECK(isExcludedDirectIPv6("::"));
    CHECK(isExcludedDirectIPv6("fe80::1"));
    CHECK(isExcludedDirectIPv6("ff02::fb"));
    CHECK(isExcludedDirectIPv6("::ffff:192.168.1.20"));
    CHECK(!isExcludedDirectIPv6("fd7a:115c:a1e0::10"));
    CHECK(!isExcludedDirectIPv6("fd00::20"));
    CHECK(!isExcludedDirectIPv6("2408:8207:1234:5678::20"));
    CHECK(isLinkLocalDirectIPv6("fe80::1"));
    CHECK(!isLinkLocalDirectIPv6("fd00::1"));
    CHECK(normalizeMappedIPv4("[::ffff:192.168.1.20]") == "192.168.1.20");
    CHECK(directBaseURL("2408:8207:1234:5678::20", 7444) == "http://[2408:8207:1234:5678::20]:7444");
    CHECK(directShareURL("2408:8207:1234:5678::20", 7444, "A3K9M7") ==
          "http://[2408:8207:1234:5678::20]:7444/t/A3K9M7");
    CHECK(directQRURL("2408:8207:1234:5678::20", 7444, "A3K9M7") ==
          "HTTP://[2408:8207:1234:5678::20]:7444/T/A3K9M7");
    CHECK(directBaseURL("192.168.1.20", 7444) == "http://192.168.1.20:7444");
    CHECK(directShareURL("192.168.1.42", 7444, "my-pass") == "http://192.168.1.42:7444/t/my-pass");
    CHECK(directQRURL("192.168.1.42", 7444, "my-pass") == "HTTP://192.168.1.42:7444/t/my-pass");
    CHECK(directShareURL("192.168.1.42", 7444, "p@ss:word") == "http://192.168.1.42:7444/t/p%40ss%3Aword");
    CHECK(directBaseURL("192.168.1.20", 17445, true) == "https://192.168.1.20:17445");
    CHECK(directShareURL("2408:8207:1234:5678::20", 17445, "A3K9M7", true) ==
          "https://[2408:8207:1234:5678::20]:17445/t/A3K9M7");
    CHECK(directQRURL("192.168.1.42", 17445, "my-pass", true) == "HTTPS://192.168.1.42:17445/t/my-pass");
    CHECK(directQRURL("192.168.1.42", 17445, "A3K9M7", true) == "HTTPS://192.168.1.42:17445/T/A3K9M7");
    CHECK(DirectConfig::kDefaultPort == 17444);
    CHECK(DirectConfig::kDefaultHttpsPort == 17445);
    CHECK(isValidDirectPassword("password123"));
    CHECK(isValidDirectPassword("P@ss:word!"));
    CHECK(!isValidDirectPassword(""));
    CHECK(!isValidDirectPassword("has space"));
    CHECK(!isValidDirectPassword("slash/no"));
    CHECK(!isValidDirectPassword(std::string(65, 'a')));
    CHECK(isValidDirectCustomAddress("192.168.1.10"));
    CHECK(isValidDirectCustomAddress("240e:39c:3f:6a10::31"));
    CHECK(isValidDirectCustomAddress("[240e:39c:3f:6a10::31]"));
    CHECK(isValidDirectCustomAddress("remote.example.com"));
    CHECK(isValidDirectCustomAddress("my-host"));
    CHECK(!isValidDirectCustomAddress(""));
    CHECK(!isValidDirectCustomAddress("http://example.com"));
    CHECK(!isValidDirectCustomAddress("bad/name"));
    CHECK(!isValidDirectCustomAddress("has space"));
    CHECK(!isValidDirectCustomAddress("bad..name"));

    DirectInterface wlan{"WLAN", "192.168.1.20", "LAN \xC2\xB7 192.168.1.20"};
    DirectInterface llEth{"Ethernet", "169.254.10.20", "Ethernet \xC2\xB7 169.254.10.20"};
    DirectInterface llAlt{"Ethernet 2", "169.254.88.5", "Ethernet 2 \xC2\xB7 169.254.88.5"};
    const std::vector<DirectInterface> active{wlan};
    const std::vector<DirectInterface> emptyActive{};
    const std::vector<DirectInterface> linkLocal{llEth, llAlt};
    const std::vector<DirectInterface> emptyLinkLocal{};

    // Explicit local 169.254.x.x Host header matches active local link-local interface
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("[::ffff:169.254.10.20]:7444", "::ffff:169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("169.254.88.5:7444", "169.254.42.9", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "169.254.42.9", emptyActive, linkLocal) == "169.254.10.20");

    // Link-local peer with non-IP Host header resolves to local link-local interface (/24 preferred, then /16)
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.88.99", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("host.local:7444", "::ffff:169.254.88.99", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.42.9", emptyActive, linkLocal) == "169.254.10.20");

    // Spoofed/non-local 169.254.x.x Host header is rejected
    CHECK(resolveDirectHostIP("169.254.99.99:7444", "192.168.1.55", active, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("169.254.99.99:7444", "192.168.1.55", emptyActive, linkLocal).empty());
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "192.168.1.55", active, emptyLinkLocal) == "192.168.1.20");

    // Normal non-link-local requests never fall back to link-local interfaces
    CHECK(resolveDirectHostIP("192.168.1.20:7444", "192.168.1.55", active, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("host.local:7444", "192.168.1.55", emptyActive, linkLocal).empty());

    // IPv6 host resolution (bracketed Host header, canonical form, and /64 fallback)
    DirectInterface wlan6{"WLAN", "2408:8207:1234:5678::20", "LAN \xC2\xB7 2408:8207:1234:5678::20"};
    const std::vector<DirectInterface> dualActive{wlan, wlan6};
    CHECK(resolveDirectHostIP("[2408:8207:1234:5678::20]:7444", "2408:8207:1234:5678::99", dualActive, linkLocal) ==
          "2408:8207:1234:5678::20");
    CHECK(resolveDirectHostIP("[2408:8207:1234:5678::0:20]:7444", "2408:8207:1234:5678::99", dualActive, linkLocal) ==
          "2408:8207:1234:5678::20");
    CHECK(resolveDirectHostIP("host.local:7444", "2408:8207:1234:5678::99", dualActive, linkLocal) ==
          "2408:8207:1234:5678::20");
    CHECK(resolveDirectHostIP("host.local:7444", "2408:8207:9999::99", active, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("host.local:7444", "192.168.1.55", dualActive, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("host.local:7444", "::ffff:192.168.1.55", dualActive, linkLocal) == "192.168.1.20");

    // 3. Per-boot local management key persistence & safe removal
    {
        wchar_t tempRoot[MAX_PATH]{};
        DWORD n = GetTempPathW(ARRAYSIZE(tempRoot), tempRoot);
        CHECK(n > 0 && n < ARRAYSIZE(tempRoot));
        const std::wstring dir = fs::join(tempRoot, L"tr-local-key-test-" + std::to_wstring(GetCurrentProcessId()));
        const std::wstring keyPath = fs::join(dir, L"local.key");
        const std::string keyA = settings::generateLocalKey();
        const std::string keyB = settings::generateLocalKey();
        CHECK(settings::isValidLocalKey(keyA));
        CHECK(settings::isValidLocalKey(keyB));
        CHECK(keyA != keyB);
        CHECK(!settings::isValidLocalKey("short"));
        CHECK(settings::writeLocalKey(keyA, keyPath));
        CHECK(settings::readLocalKey(keyPath) == keyA);
        CHECK(settings::writeLocalKey(keyB, keyPath));
        CHECK(settings::readLocalKey(keyPath) == keyB);

        auto applyTestSddl = [](const std::wstring& target, const wchar_t* sddl) -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr) || !sd) {
                return false;
            }
            PACL dacl = nullptr;
            BOOL present = FALSE, defaulted = FALSE;
            bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl &&
                      SetNamedSecurityInfoW(const_cast<LPWSTR>(target.c_str()), SE_FILE_OBJECT,
                                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                            nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
            LocalFree(sd);
            return ok;
        };

        // Pre-login SYSTEM/Admins-only ACL followed by post-login refresh grants active user access.
        CHECK(applyTestSddl(dir, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        CHECK(applyTestSddl(keyPath, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        CHECK(settings::refreshLocalKeyAcl(keyPath));
        CHECK(settings::verifyLocalKeyAcl(dir, true));
        CHECK(settings::verifyLocalKeyAcl(keyPath, true));
        CHECK(settings::readLocalKey(keyPath) == keyB);

        // Unauthorized Users read ACE is rejected by read+write ACL verification and repaired on refresh.
        CHECK(applyTestSddl(keyPath, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"));
        CHECK(settings::verifyLocalKeyAcl(keyPath, false));
        CHECK(!settings::verifyLocalKeyAcl(keyPath, true));
        CHECK(settings::refreshLocalKeyAcl(keyPath));
        CHECK(settings::verifyLocalKeyAcl(keyPath, true));

        settings::removeLocalKey(keyA, keyPath);
        CHECK(settings::readLocalKey(keyPath) == keyB);
        settings::removeLocalKey(keyB, keyPath);
        CHECK(settings::readLocalKey(keyPath).empty());
        RemoveDirectoryW(dir.c_str());
    }

    // 4. Direct Network mDNS TXT contract and live Windows DNS-SD publish/resolve/withdraw
    {
        auto props = buildDirectMdnsTxtProperties("Workstation", "192.168.1.42", 7444, "http");
        CHECK(props.size() == 5);
        CHECK(props[0].first == "name" && props[0].second == "Workstation");
        CHECK(props[1].first == "os" && props[1].second == "Windows");
        CHECK(props[2].first == "host" && props[2].second == "192.168.1.42");
        CHECK(props[3].first == "port" && props[3].second == "7444");
        CHECK(props[4].first == "scheme" && props[4].second == "http");
        for (const auto& [k, v] : props) {
            CHECK(k != "token");
        }
        CHECK(buildDirectMdnsInstanceName("My.PC") == L"My-PC._tailremote._tcp.local");

        const std::string instanceLabel = "TailRemoteTest-" + std::to_string(GetCurrentProcessId());
        const std::wstring expectedInstance = buildDirectMdnsInstanceName(instanceLabel);

        DirectMdnsAdvertiser adv;
        CHECK(!adv.isAdvertising());
        const bool started = adv.start(instanceLabel, "192.168.1.42", 17444, "http");
        CHECK(started);
        CHECK(adv.isAdvertising());

        struct ResolveResult {
            bool matched = false;
            bool sawOsWindows = false;
            bool sawPort = false;
            bool sawToken = false;
        };
        auto resolveInstance = [&](const std::wstring& fullName, ResolveResult& out) -> bool {
            HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
            if (!dnsapi) dnsapi = LoadLibraryW(L"dnsapi.dll");
            if (!dnsapi) return false;
            using FnResolve = DNS_STATUS(WINAPI*)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
            using FnResolveCancel = DNS_STATUS(WINAPI*)(PDNS_SERVICE_CANCEL);
            using FnFree = VOID(WINAPI*)(PDNS_SERVICE_INSTANCE);
            auto fnResolve = reinterpret_cast<FnResolve>(GetProcAddress(dnsapi, "DnsServiceResolve"));
            auto fnCancel = reinterpret_cast<FnResolveCancel>(GetProcAddress(dnsapi, "DnsServiceResolveCancel"));
            auto fnFree = reinterpret_cast<FnFree>(GetProcAddress(dnsapi, "DnsServiceFreeInstance"));
            if (!fnResolve || !fnCancel || !fnFree) return false;

            struct ResolveState {
                HANDLE event = nullptr;
                FnFree freeFn = nullptr;
                DNS_SERVICE_CANCEL cancel{};
                std::atomic<bool> matched{false};
                std::atomic<bool> sawOsWindows{false};
                std::atomic<bool> sawPort{false};
                std::atomic<bool> sawToken{false};
                std::atomic<int> refs{2};

                void release() {
                    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        if (event) CloseHandle(event);
                        delete this;
                    }
                }

                static VOID WINAPI callback(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
                    auto* s = static_cast<ResolveState*>(ctx);
                    if (status == ERROR_SUCCESS && inst) {
                        s->matched.store(true, std::memory_order_release);
                        for (DWORD i = 0; i < inst->dwPropertyCount; ++i) {
                            if (!inst->keys[i] || !inst->values[i]) continue;
                            std::wstring k(inst->keys[i]);
                            std::wstring v(inst->values[i]);
                            if (k == L"os" && v == L"Windows") s->sawOsWindows.store(true, std::memory_order_release);
                            if (k == L"port" && v == L"17444") s->sawPort.store(true, std::memory_order_release);
                            if (k == L"token") s->sawToken.store(true, std::memory_order_release);
                        }
                        if (s->freeFn) s->freeFn(inst);
                    }
                    if (s->event) SetEvent(s->event);
                    s->release();
                }
            };

            auto* st = new ResolveState();
            st->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            st->freeFn = fnFree;

            DNS_SERVICE_RESOLVE_REQUEST rreq{};
            rreq.Version = DNS_QUERY_REQUEST_VERSION1;
            rreq.InterfaceIndex = 0;
            rreq.QueryName = const_cast<PWSTR>(fullName.c_str());
            rreq.pResolveCompletionCallback = ResolveState::callback;
            rreq.pQueryContext = st;

            DNS_STATUS rc = fnResolve(&rreq, &st->cancel);
            if (rc == DNS_REQUEST_PENDING) {
                if (st->event && WaitForSingleObject(st->event, 3000) != WAIT_OBJECT_0) {
                    fnCancel(&st->cancel);
                    WaitForSingleObject(st->event, 1000);
                }
                out.matched = st->matched.load(std::memory_order_acquire);
                out.sawOsWindows = st->sawOsWindows.load(std::memory_order_acquire);
                out.sawPort = st->sawPort.load(std::memory_order_acquire);
                out.sawToken = st->sawToken.load(std::memory_order_acquire);
                st->release();
            } else {
                out.matched = st->matched.load(std::memory_order_acquire);
                out.sawOsWindows = st->sawOsWindows.load(std::memory_order_acquire);
                out.sawPort = st->sawPort.load(std::memory_order_acquire);
                out.sawToken = st->sawToken.load(std::memory_order_acquire);
                st->release();
                st->release();
            }
            return out.matched;
        };

        ResolveResult rctx{};
        CHECK(resolveInstance(expectedInstance, rctx));
        CHECK(rctx.sawOsWindows);
        CHECK(rctx.sawPort);
        CHECK(!rctx.sawToken);

        adv.stop();
        CHECK(!adv.isAdvertising());

        bool directCleared = false;
        for (int attempt = 0; attempt < 40; ++attempt) {
            ResolveResult afterCtx{};
            if (!resolveInstance(expectedInstance, afterCtx)) {
                directCleared = true;
                break;
            }
            Sleep(50);
        }
        CHECK(directCleared);

        const std::string devId1 = settings::loadOrCreateDeviceId();
        CHECK(settings::isValidDeviceId(devId1));
        CHECK(settings::loadOrCreateDeviceId() == devId1);

        const std::string serveUrl = "https://win-box.tail1234.ts.net:7443";
        auto tsProps = buildDirectMdnsTxtProperties("Workstation", {}, 7443, {}, serveUrl);
        CHECK(tsProps.size() == 3);
        CHECK(tsProps[0].first == "name" && tsProps[0].second == "Workstation");
        CHECK(tsProps[1].first == "os" && tsProps[1].second == "Windows");
        CHECK(tsProps[2].first == "url" && tsProps[2].second == serveUrl);
        for (const auto& [k, v] : tsProps) {
            CHECK(k != "host" && k != "port" && k != "scheme" && k != "token");
        }

        auto dualProps = buildDirectMdnsTxtProperties("Workstation", "192.168.1.42", 7444, "http", serveUrl, "dev-win-0123456789");
        CHECK(dualProps.size() == 7);
        bool sawDualUrl = false, sawDualHost = false, sawDualPort = false, sawDualScheme = false, sawDualId = false;
        for (const auto& [k, v] : dualProps) {
            if (k == "url" && v == serveUrl) sawDualUrl = true;
            if (k == "host" && v == "192.168.1.42") sawDualHost = true;
            if (k == "port" && v == "7444") sawDualPort = true;
            if (k == "scheme" && v == "http") sawDualScheme = true;
            if (k == "id" && v == "dev-win-0123456789") sawDualId = true;
            CHECK(k != "token");
        }
        CHECK(sawDualUrl && sawDualHost && sawDualPort && sawDualScheme && sawDualId);

        const std::string tsLabel = "TailRemoteTS-" + std::to_string(GetCurrentProcessId());
        const std::wstring tsExpected = buildDirectMdnsInstanceName(tsLabel);
        CHECK(adv.start(tsLabel, {}, 7443, {}, serveUrl, devId1));
        CHECK(adv.isAdvertising());

        auto resolveTailscale = [&](const std::wstring& fullName) -> bool {
            HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
            if (!dnsapi) dnsapi = LoadLibraryW(L"dnsapi.dll");
            if (!dnsapi) return false;
            using FnResolve = DNS_STATUS(WINAPI*)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
            using FnResolveCancel = DNS_STATUS(WINAPI*)(PDNS_SERVICE_CANCEL);
            using FnFree = VOID(WINAPI*)(PDNS_SERVICE_INSTANCE);
            auto fnResolve = reinterpret_cast<FnResolve>(GetProcAddress(dnsapi, "DnsServiceResolve"));
            auto fnCancel = reinterpret_cast<FnResolveCancel>(GetProcAddress(dnsapi, "DnsServiceResolveCancel"));
            auto fnFree = reinterpret_cast<FnFree>(GetProcAddress(dnsapi, "DnsServiceFreeInstance"));
            if (!fnResolve || !fnCancel || !fnFree) return false;

            struct TsState {
                HANDLE event = nullptr;
                FnFree freeFn = nullptr;
                std::wstring expectedId;
                DNS_SERVICE_CANCEL cancel{};
                std::atomic<bool> ok{false};
                std::atomic<int> refs{2};
                void release() {
                    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        if (event) CloseHandle(event);
                        delete this;
                    }
                }
                static VOID WINAPI cb(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
                    auto* s = static_cast<TsState*>(ctx);
                    if (status == ERROR_SUCCESS && inst) {
                        bool sawOs = false, sawUrl = false, sawId = false, sawBad = false;
                        for (DWORD i = 0; i < inst->dwPropertyCount; ++i) {
                            if (!inst->keys[i] || !inst->values[i]) continue;
                            std::wstring k(inst->keys[i]);
                            std::wstring v(inst->values[i]);
                            if (k == L"os" && v == L"Windows") sawOs = true;
                            if (k == L"url" && v == L"https://win-box.tail1234.ts.net:7443") sawUrl = true;
                            if (k == L"id" && v == s->expectedId) sawId = true;
                            if (k == L"host" || k == L"port" || k == L"scheme" || k == L"token") sawBad = true;
                        }
                        if (inst->wPort == 7443 && sawOs && sawUrl && sawId && !sawBad) {
                            s->ok.store(true, std::memory_order_release);
                        }
                        if (s->freeFn) s->freeFn(inst);
                    }
                    if (s->event) SetEvent(s->event);
                    s->release();
                }
            };

            auto* st = new TsState();
            st->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            st->freeFn = fnFree;
            st->expectedId.assign(devId1.begin(), devId1.end());

            DNS_SERVICE_RESOLVE_REQUEST rreq{};
            rreq.Version = DNS_QUERY_REQUEST_VERSION1;
            rreq.InterfaceIndex = 0;
            rreq.QueryName = const_cast<PWSTR>(fullName.c_str());
            rreq.pResolveCompletionCallback = TsState::cb;
            rreq.pQueryContext = st;

            bool ok = false;
            DNS_STATUS rc = fnResolve(&rreq, &st->cancel);
            if (rc == DNS_REQUEST_PENDING) {
                if (st->event && WaitForSingleObject(st->event, 3000) != WAIT_OBJECT_0) {
                    fnCancel(&st->cancel);
                    WaitForSingleObject(st->event, 1000);
                }
                ok = st->ok.load(std::memory_order_acquire);
                st->release();
            } else {
                ok = st->ok.load(std::memory_order_acquire);
                st->release();
                st->release();
            }
            return ok;
        };

        CHECK(resolveTailscale(tsExpected));
        adv.stop();
        CHECK(!adv.isAdvertising());
        bool tsCleared = false;
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (!resolveTailscale(tsExpected)) {
                tsCleared = true;
                break;
            }
            Sleep(100);
        }
        CHECK(tsCleared);
    }

    {
        auto emptyDoc = JsonDoc::parse("{}");
        auto unsetNoTS = parseDirectConfig(emptyDoc.root(), false);
        CHECK(unsetNoTS.enabled);
        CHECK(unsetNoTS.port == DirectConfig::kDefaultPort);

        auto unsetWithTS = parseDirectConfig(emptyDoc.root(), true);
        CHECK(!unsetWithTS.enabled);
        CHECK(unsetWithTS.port == DirectConfig::kDefaultPort);
        CHECK(unsetNoTS.http);
        CHECK(unsetNoTS.https);
        CHECK(unsetNoTS.httpsPort == DirectConfig::kDefaultHttpsPort);

        auto httpsOnlyDoc = JsonDoc::parse(
            R"({"directNetwork":{"enabled":true,"http":false,"https":true,"port":17444,"httpsPort":17445,"token":"A3K9M7"}})");
        auto httpsOnlyCfg = parseDirectConfig(httpsOnlyDoc.root(), true);
        CHECK(!httpsOnlyCfg.http);
        CHECK(httpsOnlyCfg.https);
        CHECK(httpsOnlyCfg.httpsPort == 17445);

        auto defaultBothDoc = JsonDoc::parse(
            R"({"directNetwork":{"enabled":true,"token":"A3K9M7"}})");
        auto defaultBothCfg = parseDirectConfig(defaultBothDoc.root(), true);
        CHECK(defaultBothCfg.http);
        CHECK(defaultBothCfg.https);
        CHECK(defaultBothCfg.port == 17444);
        CHECK(defaultBothCfg.httpsPort == 17445);

        auto noneOnDoc = JsonDoc::parse(
            R"({"directNetwork":{"enabled":true,"http":false,"https":false,"port":17444,"httpsPort":17445,"token":"A3K9M7"}})");
        auto noneOnCfg = parseDirectConfig(noneOnDoc.root(), true);
        CHECK(noneOnCfg.http);
        CHECK(!noneOnCfg.https);

        auto samePortDoc =
            JsonDoc::parse(R"({"directNetwork":{"enabled":true,"port":17445,"httpsPort":17445,"token":"A3K9M7"}})");
        auto samePortCfg = parseDirectConfig(samePortDoc.root(), true);
        CHECK(samePortCfg.port != samePortCfg.httpsPort);

        auto missingBoolDoc = JsonDoc::parse(R"({"directNetwork":{"port":8444}})");
        CHECK(parseDirectConfig(missingBoolDoc.root(), false).enabled);
        CHECK(!parseDirectConfig(missingBoolDoc.root(), true).enabled);

        auto explicitFalseDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":false,"port":7444,"token":"A3K9M7"}})");
        auto explicitFalseNoTS = parseDirectConfig(explicitFalseDoc.root(), false);
        CHECK(!explicitFalseNoTS.enabled);
        CHECK(explicitFalseNoTS.token == "A3K9M7");

        auto partialFalseDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":false}})");
        auto partialFalseNoTS = parseDirectConfig(partialFalseDoc.root(), false);
        CHECK(!partialFalseNoTS.enabled);
        CHECK(partialFalseNoTS.port == DirectConfig::kDefaultPort);

        auto explicitTrueDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":true,"port":8444,"token":"B4M7N9"}})");
        auto explicitTrueWithTS = parseDirectConfig(explicitTrueDoc.root(), true);
        CHECK(explicitTrueWithTS.enabled);
        CHECK(explicitTrueWithTS.port == 8444);
        CHECK(explicitTrueWithTS.token == "B4M7N9");
        CHECK(!explicitTrueWithTS.ipv6);

        auto ipv6OnDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":true,"ipv6":true,"port":7444,"token":"A3K9M7"}})");
        auto ipv6OnCfg = parseDirectConfig(ipv6OnDoc.root(), true);
        CHECK(ipv6OnCfg.ipv6);
        CHECK(ipv6OnCfg.token == "A3K9M7");
        CHECK(ipv6OnCfg.password.empty());

        auto passwordDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":true,"port":7444,"token":"A3K9M7","password":"my-pass"}})");
        auto passwordCfg = parseDirectConfig(passwordDoc.root(), true);
        CHECK(passwordCfg.password == "my-pass");
        CHECK(passwordCfg.customAddress.empty());

        auto customDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":true,"port":7444,"token":"A3K9M7","customAddress":"remote.example.com"}})");
        CHECK(parseDirectConfig(customDoc.root(), true).customAddress == "remote.example.com");

        // IPv6 is default-off in status and gets filtered out until enabled.
        DirectConfig statusOff;
        statusOff.enabled = true;
        statusOff.token = "A3K9M7";
        auto offDoc = directStatusDoc(statusOff, "", true);
        JsonVal offRoot = offDoc.root().view();
        CHECK(!offRoot.boolean("ipv6", true));
        CHECK(offRoot.boolean("http", false));
        CHECK(offRoot.boolean("https", false));
        CHECK(offRoot.i32("port", 0) == 17444);
        CHECK(offRoot.i32("httpsPort", 0) == 17445);
        bool offHasIpv6 = false;
        offRoot["addresses"].forEachArray([&](JsonVal a) {
            if (a.str("address").find(':') != std::string::npos) offHasIpv6 = true;
        });
        CHECK(!offHasIpv6);

        DirectConfig statusOn = statusOff;
        statusOn.ipv6 = true;
        auto onDoc = directStatusDoc(statusOn, "", true);
        JsonVal onRoot = onDoc.root().view();
        CHECK(onRoot.boolean("ipv6", false));
    }

    std::puts("test_direct_network: ALL PASSED");
    return 0;
}
