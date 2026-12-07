#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "ccppoauth2.hpp"
#include "ccppoauth2/http_client.hpp"

namespace ccppoauth2 {

/// The authorization server (or token endpoint) reported an OAuth error.
class OAuthError : public std::runtime_error {
public:
    OAuthError(std::string error, std::string description, std::string uri = {})
        : std::runtime_error(error + (description.empty() ? "" : ": " + description)),
          error_(std::move(error)),
          description_(std::move(description)),
          uri_(std::move(uri)) {}

    const std::string& error() const noexcept { return error_; }
    const std::string& description() const noexcept { return description_; }
    /// "error_uri": a page describing the error, or "".
    const std::string& error_uri() const noexcept { return uri_; }

private:
    std::string error_;
    std::string description_;
    std::string uri_;
};

/// Opens the authorization URL for the user. Receives the full https URL.
using BrowserLauncher = std::function<void(const std::string& url)>;

/// Opens @p url in the user's default browser (http/https only).
/// @throws std::runtime_error if no browser could be launched.
void open_system_browser(const std::string& url);

/// Opens @p url in a private/incognito window so existing browser sessions are not reused.
/// Tries Edge (InPrivate), Chrome (incognito), then Firefox (private window). The default browser
/// is not consulted because "private mode" is a per-browser flag.
/// @throws std::runtime_error if none of them could be launched.
void open_private_browser(const std::string& url);

/// What run_pkce_login does with the id_token in the token response.
enum class IdTokenValidation {
    Auto,      ///< Validate when the config has issuer + jwks_uri (see discover_provider); otherwise leave it unverified.
    Required,  ///< Validate; throw if the config cannot validate or the response has no id_token.
    Off        ///< Never validate. TokenResponse::id_token_claims stays empty.
};

/// Whether to send the authorization parameters through the pushed authorization request endpoint (RFC 9126).
enum class ParMode {
    Auto,  ///< Only when OAuthConfig::require_pushed_authorization_requests is set.
    Off,
    On     ///< Always (the config must have the endpoint).
};

struct PkceFlowOptions {
    IdTokenValidation id_token_validation = IdTokenValidation::Auto;
    ParMode pushed_authorization = ParMode::Auto;

    /// redirect_uri is filled in from the loopback listener and may be left empty.
    OAuthConfig config;
    /// Overrides config.default_scopes when non-empty.
    std::vector<std::string> scopes;
    /// Extra authorization parameters, e.g. {"prompt", "consent"} or {"login_hint", "a@b.c"}.
    std::vector<std::pair<std::string, std::string>> extra_authorization_params;

    std::string bind_address = "127.0.0.1";
    std::uint16_t port = 0;  ///< 0 = pick a free port (the auth server must allow any loopback port).
    std::string callback_path = "/callback";
    /// Host advertised in the redirect_uri, e.g. "localhost". Empty = bind_address.
    std::string redirect_host;
    /// PEM certificate chain + key. When set, the callback is served over HTTPS and the redirect_uri is
    /// https://... (use this when your client is registered with an https redirect such as
    /// https://localhost:9000/signin-oidc). The browser must trust the certificate.
    std::string tls_cert_file;
    std::string tls_key_file;

    /// How long to wait for the user to finish logging in.
    std::chrono::seconds login_timeout{300};

    /// Defaults to open_system_browser. Override to print the URL, drive a webview, or script tests.
    BrowserLauncher open_browser;

    /// HTML shown in the browser after the redirect is received.
    std::string success_html =
        "<!doctype html><title>Signed in</title><p>Login complete. You can close this tab.</p>";
    std::string error_html =
        "<!doctype html><title>Login failed</title><p>Login failed. You can close this tab.</p>";

    HttpClientOptions http;
};

/**
 * @brief Swap an authorization code for tokens (RFC 6749 4.1.3 + RFC 7636 4.5).
 * @throws OAuthError if the token endpoint returns an OAuth error response.
 * @throws std::runtime_error on transport errors or a malformed response.
 */
TokenResponse exchange_code(const HttpClient& http,
                            const OAuthConfig& config,
                            const std::string& authorization_code,
                            const std::string& code_verifier);

/**
 * @brief Swap a refresh token for a fresh access token (RFC 6749 6).
 *
 * The server may omit refresh_token in the reply, in which case the old one stays valid.
 * @param scopes Optional; narrows the scope. Empty = same scope as originally granted.
 * @throws OAuthError (e.g. "invalid_grant" when the refresh token expired or was revoked).
 * @throws std::runtime_error on transport errors or a malformed response.
 */
TokenResponse refresh_access_token(const HttpClient& http,
                                   const OAuthConfig& config,
                                   const std::string& refresh_token,
                                   const std::vector<std::string>& scopes = {});

/**
 * @brief Run the whole interactive flow:
 *        listen on loopback -> open browser at the auth server -> user logs in ->
 *        receive the redirect -> verify state -> exchange code (with PKCE verifier) for tokens.
 * @throws OAuthError      when the user denies access or the server reports an error.
 * @throws std::runtime_error on timeout, state mismatch or transport failure.
 */
TokenResponse run_pkce_login(PkceFlowOptions options);

}  // namespace ccppoauth2
