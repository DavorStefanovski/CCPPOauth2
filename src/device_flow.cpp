#include "ccppoauth2/device_flow.hpp"

#include <iostream>
#include <thread>

#include "ccppoauth2/jwt.hpp"
#include "oauth_internal.hpp"

namespace ccppoauth2 {

namespace {

std::string text(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

std::chrono::seconds seconds_of(const nlohmann::json& j, const char* key, std::chrono::seconds fallback) {
    const auto it = j.find(key);
    if (it != j.end() && it->is_number()) return std::chrono::seconds(static_cast<long long>(it->get<double>()));
    return fallback;
}

void default_instructions(const DeviceAuthorization& auth) {
    std::cerr << "To sign in, open " << auth.verification_uri << " and enter the code " << auth.user_code << "\n";
    if (auth.verification_uri_complete) std::cerr << "(or open " << *auth.verification_uri_complete << ")\n";
}

}  // namespace

DeviceAuthorization start_device_authorization(const HttpClient& http, const OAuthConfig& config,
                                               const std::vector<std::string>& scopes,
                                               const std::vector<std::pair<std::string, std::string>>& extra_params) {
    if (config.device_authorization_endpoint.empty()) {
        throw std::invalid_argument("OAuthConfig has no device_authorization_endpoint");
    }
    internal::Form form;
    const auto& scopes_to_use = scopes.empty() ? config.default_scopes : scopes;
    if (!scopes_to_use.empty()) {
        std::string joined;
        for (const auto& s : scopes_to_use) joined += (joined.empty() ? "" : " ") + s;
        form.emplace_back("scope", joined);
    }
    for (const auto& kv : extra_params) form.push_back(kv);

    const HttpResponse res = internal::post_authenticated(http, config, config.device_authorization_endpoint, std::move(form));
    if (!res.ok()) internal::throw_endpoint_error(res, "Device authorization endpoint");

    nlohmann::json j;
    try {
        j = nlohmann::json::parse(res.body);
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error("Device authorization endpoint returned something that is not JSON");
    }
    if (!j.is_object()) throw std::runtime_error("Device authorization response is not a JSON object");

    DeviceAuthorization auth;
    auth.device_code = text(j, "device_code");
    auth.user_code = text(j, "user_code");
    // RFC 8628 says verification_uri; Google's older endpoint says verification_url.
    auth.verification_uri = text(j, "verification_uri");
    if (auth.verification_uri.empty()) auth.verification_uri = text(j, "verification_url");
    if (const auto complete = text(j, "verification_uri_complete"); !complete.empty()) auth.verification_uri_complete = complete;
    auth.expires_in = seconds_of(j, "expires_in", auth.expires_in);
    auth.interval = seconds_of(j, "interval", auth.interval);
    if (auth.device_code.empty() || auth.user_code.empty() || auth.verification_uri.empty()) {
        throw std::runtime_error("Device authorization response is missing device_code, user_code or verification_uri");
    }
    if (auth.interval < std::chrono::seconds(1)) auth.interval = std::chrono::seconds(1);
    return auth;
}

TokenResponse poll_device_token(const HttpClient& http, const OAuthConfig& config, const DeviceAuthorization& auth,
                                const std::function<void(std::chrono::seconds)>& sleep) {
    const auto wait = sleep ? sleep : [](std::chrono::seconds s) { std::this_thread::sleep_for(s); };

    std::chrono::seconds interval = auth.interval;
    std::chrono::seconds waited{0};  // counted, not measured, so a replaced sleep() still terminates
    while (waited < auth.expires_in) {
        wait(interval);
        waited += interval;

        internal::Form form{{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"},
                            {"device_code", auth.device_code}};
        const HttpResponse res = internal::post_authenticated(http, config, config.token_endpoint, std::move(form));
        if (res.ok()) return parse_token_response(std::string_view(res.body));

        try {
            internal::throw_endpoint_error(res, "Token endpoint");
        } catch (const OAuthError& e) {
            if (e.error() == "authorization_pending") continue;
            if (e.error() == "slow_down") {
                interval += std::chrono::seconds(5);  // RFC 8628 3.5
                continue;
            }
            throw;  // access_denied, expired_token, invalid_grant, ...
        }
    }
    throw OAuthError("expired_token", "The device code expired before the user approved the sign-in");
}

TokenResponse run_device_login(DeviceFlowOptions options) {
    if (options.id_token_validation == IdTokenValidation::Required && options.config.issuer.empty()) {
        throw std::invalid_argument("ID token validation is required but OAuthConfig has no issuer / jwks_uri");
    }
    const HttpClient http(options.http);

    const DeviceAuthorization auth = start_device_authorization(http, options.config, options.scopes, options.extra_params);
    if (options.show_instructions) {
        options.show_instructions(auth);
    } else {
        default_instructions(auth);
    }

    TokenResponse token = poll_device_token(http, options.config, auth, options.sleep);

    const bool can_validate = !options.config.issuer.empty() && !options.config.jwks_uri.empty();
    const bool validate = options.id_token_validation == IdTokenValidation::Required ||
                          (options.id_token_validation == IdTokenValidation::Auto && can_validate && token.id_token);
    if (validate) {
        if (!token.id_token) throw JwtError("The token response has no id_token, but validation is required");
        token.id_token_claims = IdTokenVerifier(options.config, options.http).verify(*token.id_token);
    }
    return token;
}

}  // namespace ccppoauth2
