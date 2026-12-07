#include "ccppoauth2/sso_provider.hpp"

#include "ccppoauth2/endpoints.hpp"
#include "ccppoauth2/jwt.hpp"
#include "process_lock.hpp"

namespace ccppoauth2 {

namespace {

using Clock = std::chrono::system_clock;

constexpr int kRecordVersion = 1;

std::string claim(const nlohmann::json& claims, const char* key) {
    const auto it = claims.find(key);
    return it != claims.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

std::int64_t to_epoch(Clock::time_point t) {
    return std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch()).count();
}

Clock::time_point from_epoch(std::int64_t s) { return Clock::time_point(std::chrono::seconds(s)); }

void set_identity(User& user, const nlohmann::json& claims) {
    user.claims = claims;
    user.subject = claim(claims, "sub");
    user.name = claim(claims, "name");
    user.email = claim(claims, "email");
    user.preferred_username = claim(claims, "preferred_username");
}

// Claims of an id_token that was NOT verified (or whose verification we cannot reproduce).
void set_identity_unverified(User& user) {
    nlohmann::json claims = nlohmann::json::object();
    if (user.id_token) {
        if (auto payload = parse_jwt_payload(*user.id_token); payload && payload->is_object()) claims = *payload;
    }
    set_identity(user, claims);
    user.id_token_verified = false;
}

bool can_validate(const OAuthConfig& c) { return !c.issuer.empty() && !c.jwks_uri.empty(); }

}  // namespace

SsoProvider::SsoProvider(SsoOptions options) : options_(std::move(options)) {
    if (!options_.store) options_.store = make_os_secret_store();
    if (options_.account.empty()) {
        options_.account = options_.flow.config.client_id + "@" + options_.flow.config.authorization_endpoint;
    }
}

User SsoProvider::finish(const TokenResponse& token, const std::optional<User>& previous) {
    User user;
    user.access_token = token.access_token;
    user.scope = token.scope.value_or(previous ? previous->scope : std::string{});
    user.access_token_expires_at = Clock::now() + std::chrono::seconds(token.expires_in);
    // A refresh reply may leave these out, meaning "keep the ones you have".
    user.refresh_token = token.refresh_token ? token.refresh_token : (previous ? previous->refresh_token : std::nullopt);

    if (token.id_token) {
        user.id_token = token.id_token;
        if (token.id_token_claims) {
            set_identity(user, *token.id_token_claims);
            user.id_token_verified = true;
        } else {
            set_identity_unverified(user);
        }
    } else if (previous) {
        user.id_token = previous->id_token;
        set_identity(user, previous->claims);
        user.id_token_verified = previous->id_token_verified;
    }
    return user;
}

void SsoProvider::save(const User& user) {
    nlohmann::json record = {{"v", kRecordVersion},
                             {"access_token", user.access_token},
                             {"expires_at", to_epoch(user.access_token_expires_at)},
                             {"scope", user.scope},
                             {"idv", user.id_token_verified}};
    if (user.refresh_token) record["refresh_token"] = *user.refresh_token;
    if (user.id_token) record["id_token"] = *user.id_token;
    if (user.id_token_verified) record["claims"] = user.claims;  // the verified claims, so no re-verification of an expired token
    options_.store->set(options_.service, options_.account, record.dump());
}

std::optional<User> SsoProvider::load() {
    const auto stored = options_.store->get(options_.service, options_.account);
    if (!stored) return std::nullopt;
    try {
        const auto record = nlohmann::json::parse(*stored);
        if (!record.is_object() || record.value("v", 0) != kRecordVersion) return std::nullopt;
        User user;
        user.access_token = record.at("access_token").get<std::string>();
        user.access_token_expires_at = from_epoch(record.value("expires_at", std::int64_t{0}));
        user.scope = record.value("scope", std::string{});
        if (record.contains("refresh_token")) user.refresh_token = record.at("refresh_token").get<std::string>();
        if (record.contains("id_token")) user.id_token = record.at("id_token").get<std::string>();
        if (record.value("idv", false) && record.contains("claims") && record.at("claims").is_object()) {
            set_identity(user, record.at("claims"));
            user.id_token_verified = true;
        } else {
            set_identity_unverified(user);
        }
        return user;
    } catch (const nlohmann::json::exception&) {
        return std::nullopt;  // unreadable or from an incompatible version: treat as no session
    }
}

std::optional<User> SsoProvider::try_get_user() {
    std::lock_guard<std::mutex> lock(mutex_);

    if (!cached_) cached_ = load();
    if (!cached_) return std::nullopt;
    if (!cached_->access_token_expired(options_.refresh_skew)) return cached_;

    // Needs a refresh. Take the cross-process lock and look at the store again: another process may
    // have refreshed (and rotated the refresh token) while we waited, which makes ours useless.
    internal::ProcessLock process_lock(lock_name());
    cached_ = load();
    if (!cached_) return std::nullopt;
    if (!cached_->access_token_expired(options_.refresh_skew)) return cached_;

    if (!cached_->refresh_token) {  // expired and nothing to renew it with
        options_.store->remove(options_.service, options_.account);
        cached_.reset();
        return std::nullopt;
    }

    try {
        const HttpClient http(options_.flow.http);
        TokenResponse token = refresh_access_token(http, options_.flow.config, *cached_->refresh_token);

        const auto mode = options_.flow.id_token_validation;
        if (token.id_token && mode != IdTokenValidation::Off && can_validate(options_.flow.config)) {
            // No nonce on a refresh (OIDC Core 12.2), but signature, issuer, audience and expiry still apply.
            token.id_token_claims = IdTokenVerifier(options_.flow.config, options_.flow.http).verify(*token.id_token);
        }
        cached_ = finish(token, cached_);
        save(*cached_);
        return cached_;
    } catch (const OAuthError& e) {
        // Only "invalid_grant" means the refresh token is dead (expired, revoked, already used).
        // Anything else (server_error, temporarily_unavailable, ...) may pass, so keep the session.
        if (e.error() != "invalid_grant") throw;
        options_.store->remove(options_.service, options_.account);
        cached_.reset();
        return std::nullopt;
    }
    // Transport errors propagate too; the stored session is left alone.
}

User SsoProvider::sign_in() {
    std::lock_guard<std::mutex> lock(mutex_);
    internal::ProcessLock process_lock(lock_name());

    TokenResponse token;
    if (options_.login_method == LoginMethod::DeviceCode) {
        DeviceFlowOptions device;
        device.config = options_.flow.config;
        device.scopes = options_.flow.scopes;
        device.http = options_.flow.http;
        device.id_token_validation = options_.flow.id_token_validation;
        device.show_instructions = options_.show_device_code;
        device.sleep = options_.device_sleep;
        token = run_device_login(std::move(device));
    } else {
        token = run_pkce_login(options_.flow);
    }

    cached_ = finish(token, std::nullopt);
    save(*cached_);
    return *cached_;
}

User SsoProvider::get_user() {
    if (auto user = try_get_user()) return *user;
    return sign_in();
}

bool SsoProvider::sign_out() {
    std::lock_guard<std::mutex> lock(mutex_);
    internal::ProcessLock process_lock(lock_name());

    bool revoked_ok = true;
    const auto user = cached_ ? cached_ : load();
    if (options_.revoke_on_sign_out && user && user->refresh_token && !options_.flow.config.revocation_endpoint.empty()) {
        try {
            revoke_token(HttpClient(options_.flow.http), options_.flow.config, *user->refresh_token, "refresh_token");
        } catch (const std::exception&) {
            revoked_ok = false;  // offline or rejected: still forget it locally
        }
    }
    cached_.reset();
    options_.store->remove(options_.service, options_.account);
    return revoked_ok;
}

bool SsoProvider::has_stored_session() {
    std::lock_guard<std::mutex> lock(mutex_);
    return cached_ || options_.store->get(options_.service, options_.account).has_value();
}

nlohmann::json SsoProvider::fetch_user_info() {
    const User user = get_user();
    // Only a verified subject may be used to vouch for the UserInfo answer.
    return fetch_userinfo(HttpClient(options_.flow.http), options_.flow.config, user.access_token,
                          user.id_token_verified ? user.subject : std::string{});
}

std::optional<std::string> SsoProvider::end_session_url(const std::string& post_logout_redirect_uri) {
    if (options_.flow.config.end_session_endpoint.empty()) return std::nullopt;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto user = cached_ ? cached_ : load();
    if (!user) return std::nullopt;
    return build_end_session_url(options_.flow.config, user->id_token.value_or(""), post_logout_redirect_uri);
}

}  // namespace ccppoauth2
