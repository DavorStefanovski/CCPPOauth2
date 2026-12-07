#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>

namespace ccppoauth2 {

struct LoopbackServerOptions {
    /// Use a loopback literal such as "127.0.0.1" (never "0.0.0.0").
    std::string bind_address = "127.0.0.1";
    /// 0 picks a free ephemeral port.
    std::uint16_t port = 0;
    /// Path the authorization server redirects to.
    std::string path = "/callback";
    /// Host name used in redirect_uri(), e.g. "localhost". Empty = bind_address.
    /// It only changes the URI you advertise; the socket still binds to bind_address.
    std::string redirect_host;
    /// PEM certificate chain and private key. When both are set the listener speaks HTTPS and
    /// redirect_uri() starts with https://. Needed when the client is registered with an https redirect.
    std::string tls_cert_file;
    std::string tls_key_file;
};

/**
 * @brief One-shot HTTP(S) listener that catches the OAuth redirect (RFC 8252 loopback flow).
 *
 * The socket is bound and listening as soon as the object is constructed, so
 * redirect_uri() can be registered in the authorization request before the
 * browser is opened. Requests for other paths (favicon, pre-connects) are ignored.
 */
class LoopbackServer {
public:
    explicit LoopbackServer(const LoopbackServerOptions& options);
    explicit LoopbackServer(const std::string& bind_address = "127.0.0.1",
                            std::uint16_t port = 0,
                            std::string path = "/callback");
    ~LoopbackServer();

    LoopbackServer(const LoopbackServer&) = delete;
    LoopbackServer& operator=(const LoopbackServer&) = delete;

    std::uint16_t port() const;

    /// e.g. "http://127.0.0.1:53124/callback" or "https://localhost:9000/signin-oidc"
    std::string redirect_uri() const;

    using Params = std::map<std::string, std::string>;
    /// Builds the HTML page shown in the browser from the received callback parameters.
    using ResponseBuilder = std::function<std::string(const Params&)>;

    /**
     * @brief Block until the browser hits the callback path, then answer it.
     * @param response Called with the decoded query parameters; returns the page shown in the tab.
     * @return Decoded query parameters of the callback request.
     * @throws std::runtime_error on timeout (the server is unusable afterwards).
     */
    Params wait_for_callback(std::chrono::seconds timeout, ResponseBuilder response);

    /// Convenience: always answer with the same page.
    Params wait_for_callback(std::chrono::seconds timeout, const std::string& response_html);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace ccppoauth2
