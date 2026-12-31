#pragma once
#include <cstdint>
#include "Json.h"
#include <string>
#include <string_view>
#include <vector>

namespace tv {

struct DirectConfig {
    static constexpr uint16_t kDefaultPort = 17444;
    static constexpr uint16_t kDefaultHttpsPort = 17445;
    bool enabled = false;
    bool ipv6 = false;
    bool http = true;   // serve plain HTTP on `port`
    bool https = true;  // serve HTTPS on `httpsPort`
    uint16_t port = kDefaultPort;
    uint16_t httpsPort = kDefaultHttpsPort;
    std::string token;
    std::string password; // optional user-defined Direct Network password
    std::string customAddress; // optional custom IP or domain advertised in share links
};

struct DirectInterface {
    std::string name;
    std::string address;
    std::string label;
};

bool isValidDirectPort(int port);
std::string generateDirectToken(std::string* err = nullptr);
bool isShortDirectToken(std::string_view token);
bool isValidDirectPassword(std::string_view password);
bool isValidDirectCustomAddress(std::string_view address);
std::string normalizeShortDirectCandidate(std::string_view candidate);
bool directTokenMatches(std::string_view candidate, std::string_view expected);
bool constantTimeEqual(std::string_view a, std::string_view b);

DirectConfig parseDirectConfig(JsonVal root, bool tailscaleInstalled);
DirectConfig loadDirectConfig();
bool saveDirectConfig(const DirectConfig& cfg, std::string* err = nullptr);

bool isExcludedDirectIPv4(std::string_view ip);
bool isLinkLocalDirectIPv4(std::string_view ip);
bool isExcludedDirectIPv6(std::string_view ip);
bool isLinkLocalDirectIPv6(std::string_view ip);
std::string normalizeMappedIPv4(const std::string& raw);
int directInterfaceRank(const DirectInterface& item, uint32_t ifType, bool isHardware, bool hasGateway);

std::vector<DirectInterface> listDirectInterfaces();
std::string resolveDirectHostIP(const std::string& hostHeader, const std::string& clientIP);
std::string resolveDirectHostIP(const std::string& hostHeader, const std::string& clientIP, bool allowIPv6);
std::string resolveDirectHostIP(const std::string& hostHeader,
                                const std::string& clientIP,
                                const std::vector<DirectInterface>& active,
                                const std::vector<DirectInterface>& linkLocal);
std::string directBaseURL(const std::string& ip, uint16_t port, bool https = false);
std::string directShareURL(const std::string& ip, uint16_t port, const std::string& token, bool https = false);
std::string directQRURL(const std::string& ip, uint16_t port, const std::string& token, bool https = false);
void writeDirectStatus(MutJsonVal out, const DirectConfig& cfg, const std::string& error, bool includeToken);
MutJsonDoc directStatusDoc(const DirectConfig& cfg, const std::string& error, bool includeToken);

} // namespace tv
