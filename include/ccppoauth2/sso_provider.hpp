#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "ccppoauth2/device_flow.hpp"
#include "ccppoauth2/pkce_flow.hpp"
#include "ccppoauth2/secret_store.hpp"

namespace ccppoauth2 {

/// A signed-in user and the tokens that prove it.
struct User {
    std::string subject;             ///< "sub" claim; stable id of the user at the provider ("" without an id_token).
    std::string name;                ///< "name" claim, or "".
    std::string email;               ///< "email" claim, or "".
    std::string preferred_username;  ///< "preferred_username" claim, or "".
    /// All id_token claims. Only trustworthy when id_token_verified is true.
    nlohmann::json claims = nlohmann::json::object();
    /// The id_token's signature, issuer, audience, expiry and nonce were checked when it was received.
    /// False when the provider config has no issuer/jwks_uri (see discover_provider) or validation is Off.
    bool id_token_verified = false;

    std::string access_token;
    std::optional<std::string> refresh_token;
    std::optional<std::string> id_token;
    std::string scope;
    std::chrono::system_clock::time_point access_token_expires_at{};

    /// True when the access token is unusable now or within @p skew from now.
    bool access_token_expired(std::chrono::seconds skew = std::chrono::seconds(0)) const {
        return std::chrono::system_clock::now() + skew >= access_token_expires_at;
    }
};

/// How sign_in() gets the user to authenticate.
enum class LoginMethod {
    Browser,     ///< Opens a browser on this machine (authorization code + PKCE).
    DeviceCode   ///< Shows a code to enter on another device (RFC 8628); for machines without a browser.
};

struct SsoOptions {
    /// Provider, client and browser settings. Also used for refreshing, revoking and the device flow.
    PkceFlowOptions flow;

    LoginMethod login_method = LoginMethod::Browser;
    /// DeviceCode only: tell the user the code and URL. Defaults to printing on stderr.
    std::function<void(const DeviceAuthorization&)> show_device_code;
    /// DeviceCode only: replaces the sleep between polls (for tests).
    std::function<void(std::chrono::seconds)> device_sleep;

    /// Where the session is kept. Empty = the OS credential store (make_os_secret_store()).
    std::shared_ptr<SecretStore> store;
    /// Credential-store "service" name. Use your application's name.
    std::string service = "ccppoauth2";
    /// Credential-store "account" name. Empty = "<client_id>@<authorization_endpoint>", so different
    /// providers or clients never share a session.
    std::string account;

    /// A cached access token this close to expiring is refreshed instead of returned.
    std::chrono::seconds refresh_skew{60};

    /// sign_out() also revokes the refresh token at the provider (when it has a revocation endpoint).
    bool revoke_on_sign_out = true;
};

/**
 * @brief Single sign-on for desktop apps: "who is the current user?".
 *
 * The session (tokens and the id_token) is kept in the OS credential store, so a later run of the
 * program, or another program using the same service/account, is signed in without a browser:
 *
 * @code
 *   SsoOptions options;
 *   options.flow.config = discover_config(HttpClient(), "https://login.example.com", "my-client");
 *   options.flow.scopes = {"openid", "profile", "email", "offline_access"};
 *   options.service = "MyApp";
 *   SsoProvider sso(options);
 *   User user = sso.get_user();           // stored session, else refresh, else browser login
 *   call_api(user.access_token);          // call get_user() again before each use: it refreshes
 * @endcode
 *
 * Several processes may share one session: refreshing is serialised by a per-user named lock and the
 * stored session is re-read under it, so a rotating refresh token is redeemed only once.
 * Thread-safe. Methods that talk to the network or open a browser block.
 */
class SsoProvider {
public:
    /// @throws SecretStoreError if no store was given and this platform has no OS credential store.
    explicit SsoProvider(SsoOptions options);

    /**
     * @brief The current user without any user interaction; never opens a browser.
     *
     * Returns the stored session when its access token is still valid, otherwise redeems the refresh
     * token. Returns nullopt if there is no session, or the provider rejected the refresh token
     * (the stale session is then deleted).
     * @throws std::runtime_error on a network failure (the stored session is kept, try again later).
     * @throws OAuthError for provider errors other than invalid_grant (the session is kept).
     * @throws JwtError if a refreshed id_token fails validation.
     * @throws SecretStoreError if the credential store fails.
     */
    std::optional<User> try_get_user();

    /// Always runs the interactive login and replaces the stored session.
    /// @throws OAuthError, JwtError, std::runtime_error (see run_pkce_login / run_device_login)
    User sign_in();

    /// try_get_user(), falling back to sign_in().
    User get_user();

    /**
     * @brief Forget the stored session; first revokes the refresh token at the provider when
     *        options.revoke_on_sign_out is set and the provider has a revocation endpoint.
     * @return false if revoking was attempted and failed (e.g. offline). The local session is deleted either way.
     */
    bool sign_out();

    /// Whether a session is stored (it may still need refreshing, or be rejected by the provider).
    bool has_stored_session();

    /// OIDC UserInfo for the current user (signing in if needed). Needs OAuthConfig::userinfo_endpoint.
    /// The answer's "sub" is checked against the verified id_token.
    nlohmann::json fetch_user_info();

    /// URL that ends the provider's browser session (open it after sign_out()-ing, or instead of it).
    /// nullopt if there is no stored session or the provider has no end_session_endpoint.
    std::optional<std::string> end_session_url(const std::string& post_logout_redirect_uri = {});

    const std::string& service() const { return options_.service; }
    const std::string& account() const { return options_.account; }

private:
    User finish(const TokenResponse& token, const std::optional<User>& previous);
    void save(const User& user);
    std::optional<User> load();
    std::string lock_name() const { return options_.service + "/" + options_.account; }

    SsoOptions options_;
    std::mutex mutex_;
    std::optional<User> cached_;
};

}  // namespace ccppoauth2
