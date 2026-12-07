#include "oauth_internal.hpp"

#include <chrono>

#include "base64.hpp"
#include "ccppoauth2/jwt.hpp"

namespace ccppoauth2::internal {


std::string encode_form(const Form& form) {
    std::string out;
    for (const auto& [key, value] : form) {
        if (!out.empty()) out += '&';
        out += detail::url_encode(key) + "=" + detail::url_encode(value);
    }
    return out;
}

void apply_client_authentication(const OAuthConfig& config, const std::string& audience, Form& form, Headers& headers) {
    switch (config.client_auth) {
        case ClientAuthMethod::None:
            form.emplace_back("client_id", config.client_id);
            break;
        case ClientAuthMethod::SecretPost:
            form.emplace_back("client_id", config.client_id);
            if (!config.client_secret.empty()) form.emplace_back("client_secret", config.client_secret);
            break;
        case ClientAuthMethod::SecretBasic: {
            // RFC 6749 2.3.1: id and secret are form-urlencoded before they are base64-encoded.
            const std::string credentials = detail::url_encode(config.client_id) + ":" + detail::url_encode(config.client_secret);
            headers["Authorization"] = "Basic " + base64_standard(credentials);
            break;
        }
        case ClientAuthMethod::PrivateKeyJwt: {
            using Clock = std::chrono::system_clock;
            const auto now = std::chrono::duration_cast<std::chrono::seconds>(Clock::now().time_since_epoch()).count();
            nlohmann::json header = nlohmann::json::object();
            if (!config.client_key_id.empty()) header["kid"] = config.client_key_id;
            const nlohmann::json claims = {{"iss", config.client_id}, {"sub", config.client_id}, {"aud", audience},
                                           {"jti", generate_random_string(32)}, {"iat", now}, {"exp", now + 60}};
            form.emplace_back("client_id", config.client_id);
            form.emplace_back("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            form.emplace_back("client_assertion",
                              sign_jwt(header, claims, config.client_assertion_alg, config.client_private_key_pem));
            break;
        }
    }
}

HttpResponse post_authenticated(const HttpClient& http, const OAuthConfig& config, const std::string& url, Form form) {
    Headers headers;
    apply_client_authentication(config, url, form, headers);
    return http.post_form(url, encode_form(form), std::move(headers));
}

void throw_endpoint_error(const HttpResponse& res, const char* what) {
    // RFC 6749 5.2: {"error": "...", "error_description": "...", "error_uri": "..."}
    try {
        const auto j = nlohmann::json::parse(res.body);
        if (j.is_object() && j.contains("error") && j["error"].is_string()) {
            throw OAuthError(j["error"].get<std::string>(), j.value("error_description", std::string{}),
                             j.value("error_uri", std::string{}));
        }
    } catch (const nlohmann::json::exception&) {
        // fall through to the generic error
    }
    throw std::runtime_error(std::string(what) + " returned HTTP " + std::to_string(res.status));
}

TokenResponse parse_token_endpoint_reply(const HttpResponse& res) {
    if (!res.ok()) throw_endpoint_error(res, "Token endpoint");
    return parse_token_response(std::string_view(res.body));
}

}  // namespace ccppoauth2::internal
