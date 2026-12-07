#include "ccppoauth2/endpoints.hpp"

#include "oauth_internal.hpp"

namespace ccppoauth2 {

namespace {

void require_endpoint(const std::string& endpoint, const char* what) {
    if (endpoint.empty()) throw std::invalid_argument(std::string("OAuthConfig has no ") + what);
}

internal::Form token_form(const std::string& token, const std::string& hint) {
    internal::Form form{{"token", token}};
    if (!hint.empty()) form.emplace_back("token_type_hint", hint);
    return form;
}

}  // namespace

void revoke_token(const HttpClient& http, const OAuthConfig& config, const std::string& token,
                  const std::string& token_type_hint) {
    require_endpoint(config.revocation_endpoint, "revocation_endpoint");
    const HttpResponse res =
        internal::post_authenticated(http, config, config.revocation_endpoint, token_form(token, token_type_hint));
    if (!res.ok()) internal::throw_endpoint_error(res, "Revocation endpoint");
}

nlohmann::json introspect_token(const HttpClient& http, const OAuthConfig& config, const std::string& token,
                                const std::string& token_type_hint) {
    require_endpoint(config.introspection_endpoint, "introspection_endpoint");
    const HttpResponse res =
        internal::post_authenticated(http, config, config.introspection_endpoint, token_form(token, token_type_hint));
    if (!res.ok()) internal::throw_endpoint_error(res, "Introspection endpoint");
    try {
        return nlohmann::json::parse(res.body);
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error("Introspection endpoint returned something that is not JSON");
    }
}

nlohmann::json fetch_userinfo(const HttpClient& http, const OAuthConfig& config, const std::string& access_token,
                              const std::string& expected_subject) {
    require_endpoint(config.userinfo_endpoint, "userinfo_endpoint");
    const HttpResponse res = http.get(config.userinfo_endpoint, {{"Authorization", "Bearer " + access_token}});
    if (!res.ok()) {
        if (res.status == 401) {  // RFC 6750: the reason is in WWW-Authenticate, not in a JSON body
            throw OAuthError("invalid_token", "The UserInfo endpoint rejected the access token (HTTP 401)");
        }
        internal::throw_endpoint_error(res, "UserInfo endpoint");
    }

    nlohmann::json info;
    try {
        info = nlohmann::json::parse(res.body);
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error("UserInfo endpoint returned something that is not JSON");
    }
    if (!info.is_object()) throw std::runtime_error("UserInfo response is not a JSON object");
    if (!expected_subject.empty() && info.value("sub", std::string{}) != expected_subject) {
        throw std::runtime_error("UserInfo subject does not match the ID token subject");
    }
    return info;
}

TokenResponse request_client_credentials_token(const HttpClient& http, const OAuthConfig& config,
                                               const std::vector<std::string>& scopes) {
    internal::Form form{{"grant_type", "client_credentials"}};
    if (!scopes.empty()) {
        std::string joined;
        for (const auto& s : scopes) joined += (joined.empty() ? "" : " ") + s;
        form.emplace_back("scope", joined);
    }
    return internal::parse_token_endpoint_reply(internal::post_authenticated(http, config, config.token_endpoint, std::move(form)));
}

std::string build_end_session_url(const OAuthConfig& config, const std::string& id_token_hint,
                                  const std::string& post_logout_redirect_uri, const std::string& state) {
    require_endpoint(config.end_session_endpoint, "end_session_endpoint");
    internal::Form form;
    if (!id_token_hint.empty()) form.emplace_back("id_token_hint", id_token_hint);
    if (!post_logout_redirect_uri.empty()) {
        form.emplace_back("post_logout_redirect_uri", post_logout_redirect_uri);
        if (!state.empty()) form.emplace_back("state", state);
    }
    if (form.empty()) return config.end_session_endpoint;
    const char sep = config.end_session_endpoint.find('?') == std::string::npos ? '?' : '&';
    return config.end_session_endpoint + sep + internal::encode_form(form);
}

}  // namespace ccppoauth2
