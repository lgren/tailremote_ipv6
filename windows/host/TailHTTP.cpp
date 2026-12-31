#include "TailHTTP.h"
#include "WinFs.h"
#include <ws2tcpip.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <memory>
#include <thread>

namespace tv::http {

namespace {

bool readWholeFile(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 4 * 1024 * 1024;
    if (ok) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        size_t done = 0;
        while (done < out.size()) {
            DWORD got = 0;
            if (!ReadFile(f, out.data() + done, static_cast<DWORD>(out.size() - done), &got, nullptr) || got == 0) {
                ok = false;
                break;
            }
            done += got;
        }
    }
    CloseHandle(f);
    return ok;
}

bool writeWholeFile(const std::wstring& path, const std::vector<BYTE>& data) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
                    written == data.size();
    CloseHandle(f);
    return ok;
}

std::wstring widenAscii(const std::string& s) {
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<wchar_t>(c));
    return out;
}

bool buildSelfSignedPfx(const std::vector<std::string>& sanHosts, std::vector<BYTE>& pfxOut) {
    std::vector<BYTE> subjectBuf;
    {
        DWORD len = 0;
        if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=TailRemote Direct", CERT_X500_NAME_STR, nullptr, nullptr, &len,
                            nullptr) || len == 0) {
            return false;
        }
        subjectBuf.resize(len);
        if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=TailRemote Direct", CERT_X500_NAME_STR, nullptr,
                            subjectBuf.data(), &len, nullptr)) {
            return false;
        }
        subjectBuf.resize(len);
    }
    CERT_NAME_BLOB subject{static_cast<DWORD>(subjectBuf.size()), subjectBuf.data()};

    struct AltStorage {
        std::wstring dns;
        std::array<BYTE, 16> ip{};
        DWORD ipLen = 0;
        bool isIp = false;
    };
    std::vector<AltStorage> storage;
    std::vector<std::string> seen;
    auto addAlt = [&](const std::string& raw) {
        if (raw.empty()) return;
        std::string host = raw;
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }
        if (host.empty() || std::find(seen.begin(), seen.end(), host) != seen.end()) return;
        seen.push_back(host);
        AltStorage s;
        in_addr v4{};
        in6_addr v6{};
        if (InetPtonA(AF_INET, host.c_str(), &v4) == 1) {
            std::memcpy(s.ip.data(), &v4, 4);
            s.ipLen = 4;
            s.isIp = true;
        } else if (InetPtonA(AF_INET6, host.c_str(), &v6) == 1) {
            std::memcpy(s.ip.data(), &v6, 16);
            s.ipLen = 16;
            s.isIp = true;
        } else {
            s.dns = widenAscii(host);
        }
        storage.push_back(std::move(s));
    };
    addAlt("localhost");
    addAlt("127.0.0.1");
    addAlt("::1");
    for (const auto& h : sanHosts) addAlt(h);

    std::vector<CERT_ALT_NAME_ENTRY> entries;
    entries.reserve(storage.size());
    for (auto& s : storage) {
        CERT_ALT_NAME_ENTRY e{};
        if (s.isIp) {
            e.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            e.IPAddress.cbData = s.ipLen;
            e.IPAddress.pbData = s.ip.data();
        } else {
            e.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            e.pwszDNSName = s.dns.data();
        }
        entries.push_back(e);
    }
    CERT_ALT_NAME_INFO altInfo{};
    altInfo.cAltEntry = static_cast<DWORD>(entries.size());
    altInfo.rgAltEntry = entries.data();
    CERT_EXTENSION extensions[1]{};
    CERT_EXTENSIONS extensionList{};
    std::vector<BYTE> encodedAlt(4096);
    DWORD encodedAltLen = static_cast<DWORD>(encodedAlt.size());
    if (!entries.empty() &&
        CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &altInfo, 0, nullptr, encodedAlt.data(),
                            &encodedAltLen)) {
        extensions[0].pszObjId = const_cast<char*>(szOID_SUBJECT_ALT_NAME2);
        extensions[0].fCritical = FALSE;
        extensions[0].Value.cbData = encodedAltLen;
        extensions[0].Value.pbData = encodedAlt.data();
        extensionList.cExtension = 1;
        extensionList.rgExtension = extensions;
    }

    const std::wstring container = L"TailRemoteDirectTls" + std::to_wstring(GetCurrentProcessId());
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    PCCERT_CONTEXT cert = nullptr;
    HCERTSTORE memStore = nullptr;
    bool ok = false;
    if (CryptAcquireContextW(&prov, container.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
        if (CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
            CRYPT_KEY_PROV_INFO keyProv{};
            keyProv.pwszContainerName = const_cast<LPWSTR>(container.c_str());
            keyProv.pwszProvName = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
            keyProv.dwProvType = PROV_RSA_AES;
            keyProv.dwKeySpec = AT_KEYEXCHANGE;
            CRYPT_ALGORITHM_IDENTIFIER sigAlg{};
            sigAlg.pszObjId = const_cast<char*>(szOID_RSA_SHA256RSA);
            SYSTEMTIME start{};
            GetSystemTime(&start);
            SYSTEMTIME end = start;
            end.wYear = static_cast<WORD>(end.wYear + 10);
            cert = CertCreateSelfSignCertificate(prov, &subject, 0, &keyProv, &sigAlg, &start, &end,
                                                 extensionList.cExtension ? &extensionList : nullptr);
            if (cert) {
                memStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr);
                if (memStore &&
                    CertAddCertificateContextToStore(memStore, cert, CERT_STORE_ADD_REPLACE_EXISTING, nullptr)) {
                    CRYPT_DATA_BLOB blob{};
                    (void)PFXExportCertStoreEx(memStore, &blob, L"", nullptr, EXPORT_PRIVATE_KEYS);
                    if (blob.cbData > 0) {
                        pfxOut.resize(blob.cbData);
                        blob.pbData = pfxOut.data();
                        ok = PFXExportCertStoreEx(memStore, &blob, L"", nullptr, EXPORT_PRIVATE_KEYS) != FALSE;
                        if (ok) pfxOut.resize(blob.cbData);
                    }
                }
            }
        }
    }
    if (cert) CertFreeCertificateContext(cert);
    if (memStore) CertCloseStore(memStore, 0);
    if (key) CryptDestroyKey(key);
    if (prov) {
        CryptReleaseContext(prov, 0);
        HCRYPTPROV del = 0;
        if (CryptAcquireContextW(&del, container.c_str(), MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET) &&
            del) {
            CryptReleaseContext(del, 0);
        }
    }
    return ok;
}

} // namespace

struct TlsServer {
    CredHandle cred{};
    bool credValid = false;
    HCERTSTORE store = nullptr;
    PCCERT_CONTEXT cert = nullptr;
    std::wstring keyContainer;
    std::wstring keyProvider;
    DWORD keyProviderType = 0;
    ~TlsServer() {
        if (credValid) FreeCredentialsHandle(&cred);
        if (cert) CertFreeCertificateContext(cert);
        if (store) CertCloseStore(store, 0);
        if (!keyContainer.empty()) {
            HCRYPTPROV del = 0;
            const wchar_t* provider = keyProvider.empty() ? MS_ENH_RSA_AES_PROV_W : keyProvider.c_str();
            const DWORD providerType = keyProviderType ? keyProviderType : PROV_RSA_AES;
            if (CryptAcquireContextW(&del, keyContainer.c_str(), provider, providerType, CRYPT_DELETEKEYSET) && del) {
                CryptReleaseContext(del, 0);
            }
        }
    }
};

namespace {

bool importSelfSignedPfx(const std::vector<BYTE>& data, TlsServer& out) {
    CRYPT_DATA_BLOB blob{static_cast<DWORD>(data.size()), const_cast<BYTE*>(data.data())};
    // PKCS12_NO_PERSIST_KEY yields a key Schannel cannot use with AcquireCredentialsHandle
    // (SEC_E_NO_CREDENTIALS), so import into a temporary key container and delete it on teardown.
    HCERTSTORE store = PFXImportCertStore(&blob, L"", 0);
    if (!store) return false;
    PCCERT_CONTEXT cert = CertEnumCertificatesInStore(store, nullptr);
    if (!cert) {
        CertCloseStore(store, 0);
        return false;
    }
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc.dwFlags = SCH_CRED_NO_SYSTEM_MAPPER;
    TimeStamp expiry{};
    const SECURITY_STATUS status = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W),
                                                             SECPKG_CRED_INBOUND, nullptr, &sc, nullptr, nullptr,
                                                             &out.cred, &expiry);
    if (status != SEC_E_OK) {
        CertFreeCertificateContext(cert);
        CertCloseStore(store, 0);
        return false;
    }
    out.credValid = true;
    out.store = store;
    out.cert = cert;
    DWORD infoSize = 0;
    (void)CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &infoSize);
    if (infoSize >= sizeof(CRYPT_KEY_PROV_INFO)) {
        std::vector<BYTE> buffer(infoSize);
        if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, buffer.data(), &infoSize)) {
            const auto* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(buffer.data());
            if (info->pwszContainerName) out.keyContainer = info->pwszContainerName;
            if (info->pwszProvName) out.keyProvider = info->pwszProvName;
            out.keyProviderType = info->dwProvType;
        }
    }
    return true;
}

} // namespace

struct TlsConn {
    SOCKET socket = INVALID_SOCKET;
    CtxtHandle ctx{};
    bool ctxValid = false;
    ULONG headerSize = 0;
    ULONG trailerSize = 0;
    ULONG maxMessage = 0;
    std::vector<char> cipher;
    std::vector<char> plain;
    size_t plainOffset = 0;
    bool eof = false;
    bool failed = false;

    ~TlsConn() {
        if (ctxValid) DeleteSecurityContext(&ctx);
    }

    bool sendRaw(const char* p, size_t n) {
        while (n > 0) {
            const int sent = send(socket, p, static_cast<int>(std::min<size_t>(65536, n)), 0);
            if (sent <= 0) return false;
            p += sent;
            n -= static_cast<size_t>(sent);
        }
        return true;
    }
    bool recvMore() {
        char tmp[16384];
        const int n = recv(socket, tmp, static_cast<int>(sizeof(tmp)), 0);
        if (n <= 0) return false;
        cipher.insert(cipher.end(), tmp, tmp + n);
        return true;
    }
    bool accept(TlsServer& srv) {
        if (!recvMore()) return false;
        for (;;) {
            SecBuffer inBufs[2];
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[0].cbBuffer = static_cast<ULONG>(cipher.size());
            inBufs[0].pvBuffer = cipher.empty() ? nullptr : cipher.data();
            inBufs[1].BufferType = SECBUFFER_EMPTY;
            inBufs[1].cbBuffer = 0;
            inBufs[1].pvBuffer = nullptr;
            SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inBufs};
            SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};
            ULONG attrs = 0;
            const SECURITY_STATUS ss = AcceptSecurityContext(
                &srv.cred, ctxValid ? &ctx : nullptr, &inDesc,
                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY | ASC_REQ_SEQUENCE_DETECT |
                    ASC_REQ_REPLAY_DETECT | ASC_REQ_EXTENDED_ERROR | ASC_REQ_STREAM,
                0, &ctx, &outDesc, &attrs, nullptr);
            bool sentOk = true;
            if (outBuf.pvBuffer) {
                if (outBuf.cbBuffer > 0) {
                    sentOk = sendRaw(static_cast<const char*>(outBuf.pvBuffer), outBuf.cbBuffer);
                }
                FreeContextBuffer(outBuf.pvBuffer);
            }
            if (!sentOk) return false;
            if (ss == SEC_E_INCOMPLETE_MESSAGE) {
                if (!recvMore()) return false;
                continue;
            }
            if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
                ctxValid = true;
                size_t extraLen = 0;
                if (inBufs[1].BufferType == SECBUFFER_EXTRA) extraLen = inBufs[1].cbBuffer;
                if (extraLen > 0 && extraLen <= cipher.size()) {
                    std::memmove(cipher.data(), cipher.data() + (cipher.size() - extraLen), extraLen);
                    cipher.resize(extraLen);
                } else {
                    cipher.clear();
                }
                if (ss == SEC_E_OK) {
                    SecPkgContext_StreamSizes sizes{};
                    if (QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK ||
                        sizes.cbMaximumMessage == 0) {
                        return false;
                    }
                    headerSize = sizes.cbHeader;
                    trailerSize = sizes.cbTrailer;
                    maxMessage = sizes.cbMaximumMessage;
                    return true;
                }
                if (cipher.empty() && !recvMore()) return false;
                continue;
            }
            return false;
        }
    }
    bool fillPlain() {
        for (;;) {
            if (!cipher.empty()) {
                SecBuffer bufs[4];
                bufs[0].BufferType = SECBUFFER_DATA;
                bufs[0].cbBuffer = static_cast<ULONG>(cipher.size());
                bufs[0].pvBuffer = cipher.data();
                for (int i = 1; i < 4; ++i) {
                    bufs[i].BufferType = SECBUFFER_EMPTY;
                    bufs[i].cbBuffer = 0;
                    bufs[i].pvBuffer = nullptr;
                }
                SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};
                ULONG qop = 0;
                const SECURITY_STATUS ss = DecryptMessage(&ctx, &desc, 0, &qop);
                if (ss == SEC_E_INCOMPLETE_MESSAGE) {
                    if (!recvMore()) {
                        eof = true;
                        return false;
                    }
                    continue;
                }
                if (ss == SEC_E_OK || ss == SEC_I_CONTEXT_EXPIRED) {
                    size_t extraOffset = cipher.size();
                    for (int i = 0; i < 4; ++i) {
                        if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0 && bufs[i].pvBuffer) {
                            const char* p = static_cast<const char*>(bufs[i].pvBuffer);
                            plain.insert(plain.end(), p, p + bufs[i].cbBuffer);
                        } else if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0) {
                            const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(cipher.data());
                            const std::uintptr_t p = reinterpret_cast<std::uintptr_t>(bufs[i].pvBuffer);
                            if (p >= base && p <= base + cipher.size()) {
                                extraOffset = static_cast<size_t>(p - base);
                            } else if (bufs[i].cbBuffer <= cipher.size()) {
                                extraOffset = cipher.size() - bufs[i].cbBuffer;
                            }
                        }
                    }
                    if (extraOffset < cipher.size()) {
                        const size_t remain = cipher.size() - extraOffset;
                        std::memmove(cipher.data(), cipher.data() + extraOffset, remain);
                        cipher.resize(remain);
                    } else {
                        cipher.clear();
                    }
                    if (ss == SEC_I_CONTEXT_EXPIRED) eof = true;
                    if (!plain.empty()) return true;
                    if (eof) return false;
                    if (cipher.empty() && !recvMore()) {
                        eof = true;
                        return false;
                    }
                    continue;
                }
                failed = true;
                return false;
            }
            if (!recvMore()) {
                eof = true;
                return false;
            }
        }
    }
    int read(char* out, int max) {
        while (plainOffset >= plain.size()) {
            plain.clear();
            plainOffset = 0;
            if (eof || failed) return 0;
            if (!fillPlain()) return 0;
        }
        const size_t n = std::min<size_t>(static_cast<size_t>(max), plain.size() - plainOffset);
        std::memcpy(out, plain.data() + plainOffset, n);
        plainOffset += n;
        return static_cast<int>(n);
    }
    bool write(std::string_view data) {
        if (maxMessage == 0) return false;
        std::vector<char> header(headerSize);
        std::vector<char> payload(maxMessage);
        std::vector<char> trailer(trailerSize);
        while (!data.empty()) {
            const size_t chunk = std::min<size_t>(data.size(), maxMessage);
            std::memcpy(payload.data(), data.data(), chunk);
            SecBuffer bufs[4];
            bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
            bufs[0].cbBuffer = headerSize;
            bufs[0].pvBuffer = header.data();
            bufs[1].BufferType = SECBUFFER_DATA;
            bufs[1].cbBuffer = static_cast<ULONG>(chunk);
            bufs[1].pvBuffer = payload.data();
            bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
            bufs[2].cbBuffer = trailerSize;
            bufs[2].pvBuffer = trailer.data();
            bufs[3].BufferType = SECBUFFER_EMPTY;
            bufs[3].cbBuffer = 0;
            bufs[3].pvBuffer = nullptr;
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};
            if (EncryptMessage(&ctx, 0, &desc, 0) != SEC_E_OK) return false;
            for (int i = 0; i < 3; ++i) {
                if (bufs[i].cbBuffer > 0 && bufs[i].pvBuffer) {
                    if (!sendRaw(static_cast<const char*>(bufs[i].pvBuffer), bufs[i].cbBuffer)) return false;
                }
            }
            data.remove_prefix(chunk);
        }
        return true;
    }
};

bool Server::enableTls(const std::wstring& pfxPath, const std::vector<std::string>& sanHosts) {
    auto tls = std::make_unique<TlsServer>();
    std::vector<BYTE> data;
    if (readWholeFile(pfxPath, data) && importSelfSignedPfx(data, *tls)) {
        tls_ = std::move(tls);
        return true;
    }
    if (!buildSelfSignedPfx(sanHosts, data)) return false;
    if (!pfxPath.empty()) {
        const std::wstring parent = fs::parentPath(pfxPath);
        if (!parent.empty()) CreateDirectoryW(parent.c_str(), nullptr);
        (void)writeWholeFile(pfxPath, data);
    }
    tls = std::make_unique<TlsServer>();
    if (!importSelfSignedPfx(data, *tls)) return false;
    tls_ = std::move(tls);
    return true;
}

namespace {
using View = std::string_view;
constexpr size_t headerLimit = 65536;
std::string lower(View text) {
    std::string result(text);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}
View trim(View s) {
    auto first = s.find_first_not_of(" \t");
    return first == s.npos ? View{} : s.substr(first, s.find_last_not_of(" \t") - first + 1);
}
View take(View& s, char delim) {
    auto i = s.find(delim);
    auto part = s.substr(0, i);
    s = i == s.npos ? View{} : s.substr(i + 1);
    return part;
}
bool token(View s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               View("!#$%&'*+-.^_`|~").find(char(c)) != View::npos;
    });
}
bool field(View line, View& key, View& value) {
    if (line.find(':') == line.npos) return false;
    key = take(line, ':');
    value = trim(line);
    return token(key) && std::none_of(value.begin(), value.end(), [](unsigned char c){
        return (c < 32 && c != '\t') || c == 127;
    });
}
bool number(View text, uint64_t& n, int base) {
    if (text.empty()) return false;
    auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n, base);
    return ec == std::errc{} && end == text.data() + text.size();
}
bool decode(View input, std::string& out, bool query) {
    for (size_t i = 0; i < input.size(); ++i) {
        unsigned char c = input[i];
        if (c == '%') {
            uint64_t byte;
            if (input.size()-i < 3 || !number(input.substr(i+1, 2), byte, 16)) return false;
            c = static_cast<unsigned char>(byte);
            i += 2;
        } else if (query && c == '+') c = ' ';
        if (c < 32 || c == 127) return false;
        out += char(c);
    }
    return true;
}
bool writeAll(SOCKET socket, TlsConn* tls, View data) {
    if (tls) return tls->write(data);
    while (!data.empty()) {
        int n = send(socket, data.data(), int(std::min<size_t>(65536, data.size())), 0);
        if (n <= 0) return false;
        data.remove_prefix(n);
    }
    return true;
}

// A connection owns its buffer across every header, body and subsequent request.
struct Input {
    SOCKET socket;
    TlsConn* tls;
    std::array<char, 16384> buffer;
    View pending;
    ULONGLONG headerDeadline = 0;
    bool setRecvTimeout(DWORD ms) {
        return setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&ms), sizeof(ms)) == 0;
    }
    bool refill() {
        if (!pending.empty()) return true;
        if (headerDeadline) {
            ULONGLONG now = GetTickCount64();
            if (now >= headerDeadline) return false;
            DWORD rem = DWORD(std::min<ULONGLONG>(30000, headerDeadline - now));
            if (rem == 0) rem = 1;
            setRecvTimeout(rem);
        }
        int n = tls ? tls->read(buffer.data(), int(buffer.size()))
                    : recv(socket, buffer.data(), int(buffer.size()), 0);
        if (n <= 0) return false;
        pending = View(buffer.data(), n);
        return true;
    }
    int line(std::string& out, size_t& budget) {
        out.clear();
        while (refill()) {
            auto lf = pending.find('\n');
            auto n = lf == pending.npos ? pending.size() : lf + 1;
            if (n > budget) return 431;
            budget -= n;
            out.append(pending.substr(0, n));
            pending.remove_prefix(n);
            if (lf != View::npos) {
                if (!out.ends_with("\r\n")) return 400;
                out.resize(out.size()-2);
                return 200;
            }
        }
        return 0;
    }
    bool bytes(uint64_t count, const Sink& consume) {
        while (count) {
            if (!refill()) return false;
            size_t n = size_t(std::min<uint64_t>(count, pending.size()));
            if (!consume(pending.data(), n)) return false;
            pending.remove_prefix(n);
            count -= n;
        }
        return true;
    }
    bool chunks(const Sink& consume) {
        std::string s;
        for (;;) {
            size_t budget = headerLimit;
            if (line(s, budget) != 200) return false;
            uint64_t n;
            auto semi = View(s).find(';');
            View sizePart = View(s).substr(0, semi);
            while (!sizePart.empty() && (sizePart.back() == ' ' || sizePart.back() == '\t')) sizePart.remove_suffix(1);
            if (!number(sizePart, n, 16)) return false;
            if (semi != View::npos) {
                View ext = View(s).substr(semi + 1);
                bool inQuotes = false, escaped = false;
                for (unsigned char c : ext) {
                    if (c == 0 || c == '\r' || c == '\n' || (c < 0x20 && c != '\t') || c == 0x7f) return false;
                    if (inQuotes) {
                        if (escaped) escaped = false;
                        else if (c == '\\') escaped = true;
                        else if (c == '"') inQuotes = false;
                    } else if (c == '"') {
                        inQuotes = true;
                    }
                }
                if (inQuotes) return false;
            }
            if (!n) {
                View k, v;
                while (line(s, budget) == 200) {
                    if (s.empty()) return true;
                    if (!field(s, k, v)) return false;
                }
                return false;
            }
            if (!bytes(n, consume)) return false;
            budget = 2;
            if (line(s, budget) != 200 || !s.empty()) return false;
        }
    }
};

int headers(Input& in, Request& req) {
    size_t budget = headerLimit;
    std::string s;
    in.headerDeadline = 0;
    in.setRecvTimeout(30000);
    if (!in.refill()) return 0;
    in.headerDeadline = GetTickCount64() + 30000;
    struct DeadlineReset {
        Input& in;
        ~DeadlineReset() { in.headerDeadline = 0; in.setRecvTimeout(30000); }
    } reset{in};
    int status = in.line(s, budget);
    if (status != 200) return status;
    View start(s);
    req.method = take(start, ' ');
    auto target = take(start, ' ');
    if (start != "HTTP/1.1" || !token(req.method) || !target.starts_with('/') ||
        !decode(take(target, '?'), req.path, false)) return 400;
    while (!target.empty()) {
        auto pair = take(target, '&');
        std::string key, value;
        if (!decode(take(pair, '='), key, true) || !decode(pair, value, true)) return 400;
        req.params.try_emplace(std::move(key), std::move(value));
    }
    bool haveLength = false;
    while ((status = in.line(s, budget)) == 200 && !s.empty()) {
        View k, v;
        if (!field(s, k, v)) return 400;
        auto key = lower(k);
        if (key == "content-length") {
            for (;;) {
                auto comma = v.find(',');
                uint64_t n;
                if (!number(trim(take(v, ',')), n, 10) || (haveLength && n != req.contentLength)) return 400;
                haveLength = true;
                req.contentLength = n;
                if (comma == v.npos) break;
            }
            req.headers[key] = std::to_string(req.contentLength);
        } else {
            auto [it, inserted] = req.headers.try_emplace(key, v);
            if (!inserted) {
                if (key == "host" || key == "transfer-encoding") return 400;
                it->second += ", ";
                it->second += v;
            }
        }
    }
    if (status != 200) return status;
    if (req.has_header("host")) {
        std::string h = req.get_header_value("host");
        if (h.empty()) return 400;
        for (unsigned char c : h) {
            if (c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#') return 400;
        }
    }
    if (req.has_header("transfer-encoding") &&
        (haveLength || lower(req.get_header_value("transfer-encoding")) != "chunked")) return 400;
    return 200;
}

bool match(View pattern, Request& r) {
    auto pos = pattern.find('{');
    if (pos == pattern.npos) return pattern == r.path;
    View path(r.path);
    auto suffix = pattern.substr(pattern.find('}', pos) + 1);
    if (!path.starts_with(pattern.substr(0, pos))) return false;
    path.remove_prefix(pos);
    if (!path.ends_with(suffix)) return false;
    path.remove_suffix(suffix.size());
    if (path.empty() || path.find('/') != path.npos) return false;
    if (pattern.substr(pos).starts_with("{session}") && path.find_first_not_of("0123456789abcdefABCDEF-") != path.npos) return false;
    r.segment = path;
    return true;
}
bool closeRequested(const Request& req) {
    auto value = lower(req.get_header_value("connection"));
    View list(value);
    while (!list.empty()) if (trim(take(list, ',')) == "close") return true;
    return false;
}
bool respond(SOCKET s, TlsConn* tls, Response& res, bool head, bool close) {
    bool hasCacheControl = false;
    for (const auto& [k, _] : res.headers) {
        if (lower(k) == "cache-control") { hasCacheControl = true; break; }
    }
    if (!hasCacheControl) res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Content-Length", std::to_string(res.provider ? res.fileSize : res.body.size()));
    if (close) res.set_header("Connection", "close");
    std::string out = "HTTP/1.1 " + std::to_string(res.status) + " \r\n";
    for (const auto& [k, v] : res.headers) out += k + ": " + v + "\r\n";
    out += "\r\n";
    if (!head && !res.provider && !res.body.empty() && res.body.size() <= 16384) {
        out.append(res.body);
        return writeAll(s, tls, out);
    }
    if (!writeAll(s, tls, out)) return false;
    if (head) return true;
    if (res.provider) return res.provider([s, tls](const char* p, size_t n){ return writeAll(s, tls, {p, n}); });
    return writeAll(s, tls, res.body);
}
void lingerClose(SOCKET s) {
    shutdown(s, SD_SEND);
    DWORD ms = 100;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    char buf[8192];
    auto deadline = GetTickCount64() + ms;
    while (GetTickCount64() < deadline && recv(s, buf, sizeof(buf), 0) > 0) {}
}
} // namespace

TransferPacer& globalTransferPacer() {
    static TransferPacer pacer;
    return pacer;
}

uint64_t TransferPacer::monotonicNowNs() {
    static const uint64_t freq = [] {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f.QuadPart > 0 ? static_cast<uint64_t>(f.QuadPart) : 1ull;
    }();
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    const uint64_t ticks = static_cast<uint64_t>(now.QuadPart);
    const uint64_t sec = ticks / freq;
    const uint64_t rem = ticks % freq;
    return sec * 1'000'000'000ull + (rem * 1'000'000'000ull) / freq;
}

void TransferPacer::sessionStarted() {
    std::lock_guard lock(mutex_);
    ++activeSessions_;
}

void TransferPacer::sessionEnded() {
    std::lock_guard lock(mutex_);
    if (activeSessions_ > 0) --activeSessions_;
    if (activeSessions_ == 0) {
        capBytesPerSec_.store(0, std::memory_order_release);
        clock_ = {};
    }
}

void TransferPacer::noteCongestion() {
    const uint64_t now = monotonicNowNs();
    std::lock_guard lock(mutex_);
    if (activeSessions_ <= 0) return;
    const uint64_t cap = capBytesPerSec_.load(std::memory_order_relaxed);
    const uint64_t next = tr_pacer_congest(&clock_, cap, now);
    if (next != cap) capBytesPerSec_.store(next, std::memory_order_release);
}

uint64_t TransferPacer::reserveDeadlineNs(size_t bytes) {
    if (bytes == 0 || capBytesPerSec_.load(std::memory_order_acquire) == 0) {
        return 0;
    }
    const uint64_t now = monotonicNowNs();
    std::lock_guard lock(mutex_);
    const uint64_t cap = capBytesPerSec_.load(std::memory_order_relaxed);
    uint64_t next = cap;
    const uint64_t deadline = tr_pacer_reserve(&clock_, &next, now, bytes);
    if (next != cap) capBytesPerSec_.store(next, std::memory_order_release);
    return deadline;
}

void TransferPacer::pace(size_t bytes, const std::atomic<bool>* abort) {
    const uint64_t target = reserveDeadlineNs(bytes);
    if (target == 0) {
        return;
    }
    const uint64_t sliceNs = abort ? TR_PACER_ABORT_SLICE_NS : TR_PACER_MAX_WAIT_NS;
    for (;;) {
        if (abort && abort->load(std::memory_order_relaxed)) {
            return;
        }
        const uint64_t now = monotonicNowNs();
        if (now >= target || capBytesPerSec_.load(std::memory_order_acquire) == 0) {
            return;
        }
        const uint64_t waitNs = std::min(sliceNs, target - now);
        if (waitNs < TR_PACER_MIN_WAIT_NS) {
            return;
        }
        Sleep(static_cast<DWORD>(waitNs / 1'000'000ull));
    }
}

bool Request::has_header(View k) const { return headers.contains(lower(k)); }
std::string Request::get_header_value(View k) const {
    auto it = headers.find(lower(k));
    return it == headers.end() ? "" : it->second;
}
std::string Request::get_param_value(const std::string& k) const {
    auto it = params.find(k);
    return it == params.end() ? "" : it->second;
}
void Response::set_content(std::string data, std::string type) {
    provider = {};
    body = std::move(data);
    set_header("Content-Type", std::move(type));
}
bool Response::file(HANDLE raw, std::string type) {
    if (!raw || raw == INVALID_HANDLE_VALUE) return false;
    std::shared_ptr<void> handle(raw, [](void* h) { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); });
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(raw, &sz) || sz.QuadPart < 0) return false;
    fileSize = static_cast<uint64_t>(sz.QuadPart);
    set_header("Content-Type", std::move(type));
    const std::atomic<bool>* abort = stopFlag;
    provider = [handle, size=fileSize, abort](const Sink& sink) {
        char buf[65536];
        const bool paceTransfer = size >= (256ull * 1024);
        for (auto left = size; left;) {
            if (abort && abort->load(std::memory_order_relaxed)) return false;
            DWORD want = static_cast<DWORD>(std::min<uint64_t>(sizeof(buf), left));
            DWORD got = 0;
            if (!ReadFile(handle.get(), buf, want, &got, nullptr) || got == 0) return false;
            if (paceTransfer) {
                globalTransferPacer().pace(got, abort);
                if (abort && abort->load(std::memory_order_relaxed)) return false;
            }
            if (!sink(buf, got)) return false;
            left -= got;
        }
        return true;
    };
    return true;
}
bool Response::file(const std::wstring& path, std::string type) {
    HANDLE raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    return file(raw, std::move(type));
}
void Server::mount(const std::wstring& path) {
    root = fs::canonicalPath(path);
}
bool Server::staticFile(const std::string& path, Response& res) const {
    if (root.empty()) return false;
    View rest(path);
    rest.remove_prefix(1);
    if (rest.empty()) rest = "index.html";
    std::wstring file = root;
    while (!rest.empty()) {
        auto part = take(rest, '/');
        if (part.empty() || part == "." || part == ".." || part.ends_with('.') || part.ends_with(' ') ||
            part.find_first_of("\\:*?\"<>|") != part.npos) return false;
        int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, part.data(), int(part.size()), nullptr, 0);
        if (wlen <= 0) return false;
        std::wstring wpart(wlen, L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, part.data(), int(part.size()), wpart.data(), wlen) <= 0)
            return false;
        file = fs::join(file, wpart);
    }
    file = fs::canonicalPath(file);
    if (file.empty() || !fs::isRegularFile(file)) return false;
    if (!fs::isPathWithinRoot(file, root)) return false;
    std::wstring wext = fs::extension(file);
    std::string ext;
    ext.reserve(wext.size());
    for (wchar_t c : wext) {
        if (c < 0x80) ext.push_back(static_cast<char>(c));
        else { ext.clear(); break; }
    }
    static const Fields types{{".html","text/html"},{".js","text/javascript"},{".css","text/css"},
                              {".webp","image/webp"},{".png","image/png"},{".svg","image/svg+xml"}};
    auto it = types.find(lower(ext));
    return res.file(file, it == types.end() ? "application/octet-stream" : it->second);
}

void Server::serve(SOCKET s, std::string peer, int port, TlsConn* tls) {
    Input input{s, tls, {}, {}};
    for (;;) {
        Request req;
        req.remote_addr = peer;
        req.remote_port = port;
        req.tls = tls != nullptr;
        Response res;
        res.stopFlag = &stopping_;
        int status = headers(input, req);
        if (!status) break;
        bool chunked = req.has_header("transfer-encoding");
        bool consumed = !chunked && !req.contentLength;
        auto expect = lower(req.get_header_value("expect"));
        bool close = status != 200 || closeRequested(req);
        ContentReader read = [&](const Sink& sink) {
            if (consumed) return true;
            if (!expect.empty() && !writeAll(s, tls, "HTTP/1.1 100 Continue\r\n\r\n")) return false;
            consumed = chunked ? input.chunks(sink) : input.bytes(req.contentLength, sink);
            return consumed;
        };
        if (status != 200) res.status = status;
        else if (!expect.empty() && expect != "100-continue") { res.status = 417; close = true; }
        else if (!pre || pre(req, res) == HandlerResponse::Unhandled) {
            auto method = req.method == "HEAD" ? "GET" : req.method;
            auto route = std::find_if(routes.begin(), routes.end(), [&](const Route& r){
                return r.method == method && match(r.path, req);
            });
            if (route == routes.end()) {
                if (method != "GET" || !staticFile(req.path, res)) res.status = 404;
            } else if (route->stream) route->stream(req, res, read);
            else {
                bool ok = (method == "GET");
                if (!ok) {
                    input.headerDeadline = GetTickCount64() + 30000;
                    struct BodyDeadlineReset {
                        Input& in;
                        ~BodyDeadlineReset() { in.headerDeadline = 0; in.setRecvTimeout(30000); }
                    } bodyReset{input};
                    ok = read([&](const char* p, size_t n){ req.body.append(p, n); return true; });
                }
                if (ok) route->handler(req, res);
                else res.status = 400;
            }
        }
        close |= !consumed;
        if (!respond(s, tls, res, req.method == "HEAD", close)) break;
        if (close) { lingerClose(s); break; }
    }
}
Server::Server() {
    WSADATA data;
    wsaOk_ = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
}
Server::~Server() { stop(); if (wsaOk_) WSACleanup(); }
int Server::bind(const char* address, int port) {
    if (!wsaOk_) return -1;
    addrinfo hints{}, *ai = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(address, std::to_string(port).c_str(), &hints, &ai)) return -1;
    std::lock_guard lock(mutex);
    SOCKET s = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
    BOOL exclusive = TRUE;
    if (s != INVALID_SOCKET && ai->ai_family == AF_INET6) {
        DWORD v6only = 0; /* Dual-stack wildcard listener accepts IPv4 and IPv6 */
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
    }
    sockaddr_storage bound{};
    int len = sizeof(bound);
    int result = -1;
    if (s != INVALID_SOCKET && listener == INVALID_SOCKET &&
        !setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<char*>(&exclusive), sizeof(exclusive)) &&
        !::bind(s, ai->ai_addr, int(ai->ai_addrlen)) && !listen(s, SOMAXCONN) &&
        !getsockname(s, reinterpret_cast<sockaddr*>(&bound), &len)) {
        listener = s;
        stopping_.store(false, std::memory_order_release);
        result = ntohs(bound.ss_family == AF_INET ? reinterpret_cast<sockaddr_in*>(&bound)->sin_port
                                                  : reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port);
    } else if (s != INVALID_SOCKET) closesocket(s);
    freeaddrinfo(ai);
    return result;
}
void Server::listen_after_bind() {
    std::unique_lock lock(mutex);
    while (listener != INVALID_SOCKET) {
        SOCKET listening = listener;
        lock.unlock();
        sockaddr_storage addr{};
        int len = sizeof(addr);
        SOCKET s = accept(listening, reinterpret_cast<sockaddr*>(&addr), &len);
        int acceptErr = (s == INVALID_SOCKET) ? WSAGetLastError() : 0;
        lock.lock();
        if (s == INVALID_SOCKET) {
            if (listener == INVALID_SOCKET) break;
            if (acceptErr == WSAECONNRESET || acceptErr == WSAEINTR ||
                acceptErr == WSAEWOULDBLOCK || acceptErr == WSAEMFILE || acceptErr == WSAENOBUFS) {
                if (acceptErr == WSAEMFILE || acceptErr == WSAENOBUFS) Sleep(10);
                continue;
            }
            break;
        }
        if (listener == INVALID_SOCKET || workers.size() >= 64) { closesocket(s); continue; }
        BOOL nodelay = TRUE;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        DWORD ms = 30000;
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&ms), sizeof(ms)) ||
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&ms), sizeof(ms))) {
            closesocket(s);
            continue;
        }
        insertUnique(workers, s);
        std::thread([this, s, addr, len]{
            char host[NI_MAXHOST], port[NI_MAXSERV];
            std::string peerHost;
            if (!getnameinfo(reinterpret_cast<const sockaddr*>(&addr), len, host, sizeof(host),
                             port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV)) {
                peerHost = host;
                /* Normalize IPv4-mapped IPv6 peers from a dual-stack listener to plain IPv4. */
                if (addr.ss_family == AF_INET6) {
                    in6_addr v6{};
                    if (InetPtonA(AF_INET6, peerHost.c_str(), &v6) == 1) {
                        const uint8_t* b = reinterpret_cast<const uint8_t*>(&v6);
                        bool mapped = true;
                        for (int i = 0; i < 10; ++i) if (b[i] != 0) { mapped = false; break; }
                        if (mapped && b[10] == 0xffu && b[11] == 0xffu) {
                            in_addr v4{};
                            std::memcpy(&v4, b + 12, 4);
                            char v4buf[INET_ADDRSTRLEN]{};
                            if (InetNtopA(AF_INET, &v4, v4buf, sizeof(v4buf))) peerHost = v4buf;
                        }
                    }
                }
                if (tls_) {
                    TlsConn conn;
                    conn.socket = s;
                    if (conn.accept(*tls_)) serve(s, peerHost, std::atoi(port), &conn);
                } else {
                    serve(s, peerHost, std::atoi(port), nullptr);
                }
            }
            std::lock_guard finished(mutex);
            closesocket(s);
            std::erase(workers, s);
            done.notify_all();
        }).detach();
    }
    done.wait(lock, [&]{ return workers.empty(); });
}
void Server::stop() {
    std::lock_guard lock(mutex);
    stopping_.store(true, std::memory_order_release);
    if (listener != INVALID_SOCKET) { closesocket(listener); listener = INVALID_SOCKET; }
    for (auto s : workers) {
        shutdown(s, SD_BOTH);
        // Winsock can leave a synchronous recv pending after SD_RECEIVE.
        CancelIoEx(reinterpret_cast<HANDLE>(s), nullptr);
    }
}
} // namespace tv::http
