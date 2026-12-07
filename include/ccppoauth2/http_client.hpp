#pragma once

#include <chrono>
#include <map>
#include <string>
#include <string_view>

namespace ccppoauth2 {

/// A parsed http:// or https:// URL.
struct Url {
    std::string scheme;  ///< "http" or "https"
    std::string host;
    std::string port;    ///< Explicit port, or the scheme default ("80"/"443").
    std::string target;  ///< Path plus query, always starting with '/'.

    bool is_https() const { return scheme == "https"; }
};

/// @throws std::invalid_argument if the URL is not a valid http(s) URL.
Url parse_url(std::string_view url);

using Headers = std::map<std::string, std::string>;

struct HttpResponse {
    int status = 0;
    Headers headers;
    std::string body;

    bool ok() const { return status >= 200 && status < 300; }
};

struct HttpClientOptions {
    /// Applies to each phase (resolve is not covered), i.e. connect, handshake, write, read.
    std::chrono::seconds timeout{30};
    /// Optional PEM CA bundle. When empty the operating system trust store is used.
    std::string ca_file;
    std::string user_agent = "ccppoauth2/0.1";

    /// HTTP proxy, "http://[user:password@]host:port" (Basic proxy authentication only). HTTPS targets are
    /// tunnelled through it with CONNECT, so TLS is still verified end to end. Empty = see use_environment_proxy.
    std::string proxy;
    /// When proxy is empty, honour HTTPS_PROXY / HTTP_PROXY / NO_PROXY (and the lower-case spellings).
    /// Loopback addresses ("localhost", 127.0.0.1, ::1) never go through a proxy.
    bool use_environment_proxy = true;

    /// Extra attempts for GET requests after a transport error or a 502/503/504 answer (discovery, JWKS,
    /// UserInfo). POST is never retried: replaying a token request could redeem a code or refresh token twice.
    int get_retries = 2;
    std::chrono::milliseconds retry_backoff{250};  ///< Doubles with every retry.
};

/**
 * @brief Minimal blocking HTTP/HTTPS client built on Boost.Beast.
 *
 * TLS certificates and host names are always verified. Redirects are not followed,
 * which is what an OAuth token endpoint client wants.
 */
class HttpClient {
public:
    explicit HttpClient(HttpClientOptions options = {});

    /// @throws std::runtime_error (or boost::system::system_error) on transport failure.
    HttpResponse get(const std::string& url, const Headers& headers = {}) const;

    /// POST with an arbitrary body; set Content-Type in @p headers.
    HttpResponse post(const std::string& url, std::string body, const Headers& headers = {}) const;

    /// POST application/x-www-form-urlencoded (body must already be encoded).
    HttpResponse post_form(const std::string& url, std::string encoded_body, Headers headers = {}) const;

private:
    HttpClientOptions options_;
};

}  // namespace ccppoauth2
