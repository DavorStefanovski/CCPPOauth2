#include "ccppoauth2/discovery.hpp"

#include <algorithm>

namespace ccppoauth2 {

namespace {

std::string text(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

bool flag(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    return it != j.end() && it->is_boolean() && it->get<bool>();
}

std::vector<std::string> list(const nlohmann::json& j, const char* key) {
    std::vector<std::string> out;
    const auto it = j.find(key);
    if (it != j.end() && it->is_array()) {
        for (const auto& v : *it) if (v.is_string()) out.push_back(v.get<std::string>());
    }
    return out;
}

bool contains(const std::vector<std::string>& v, const char* s) { return std::find(v.begin(), v.end(), s) != v.end(); }

std::string without_trailing_slashes(std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

}  // namespace

ProviderMetadata discover_provider(const HttpClient& http, const std::string& issuer) {
    const std::string base = without_trailing_slashes(issuer);
    const HttpResponse res = http.get(base + "/.well-known/openid-configuration");
    if (!res.ok()) {
        throw std::runtime_error("OpenID discovery failed: HTTP " + std::to_string(res.status) + " from " + base);
    }

    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(res.body);
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error("OpenID discovery returned something that is not JSON");
    }
    if (!doc.is_object()) throw std::runtime_error("OpenID discovery document is not a JSON object");

    ProviderMetadata m;
    m.issuer = text(doc, "issuer");
    if (without_trailing_slashes(m.issuer) != base) {
        throw std::runtime_error("OpenID discovery issuer mismatch: asked for " + base + ", document says \"" + m.issuer + "\"");
    }
    m.authorization_endpoint = text(doc, "authorization_endpoint");
    m.token_endpoint = text(doc, "token_endpoint");
    m.userinfo_endpoint = text(doc, "userinfo_endpoint");
    m.jwks_uri = text(doc, "jwks_uri");
    m.revocation_endpoint = text(doc, "revocation_endpoint");
    m.introspection_endpoint = text(doc, "introspection_endpoint");
    m.end_session_endpoint = text(doc, "end_session_endpoint");
    m.device_authorization_endpoint = text(doc, "device_authorization_endpoint");
    m.pushed_authorization_request_endpoint = text(doc, "pushed_authorization_request_endpoint");
    m.require_pushed_authorization_requests = flag(doc, "require_pushed_authorization_requests");
    m.authorization_response_iss_parameter_supported = flag(doc, "authorization_response_iss_parameter_supported");
    m.scopes_supported = list(doc, "scopes_supported");
    m.code_challenge_methods_supported = list(doc, "code_challenge_methods_supported");
    m.token_endpoint_auth_methods_supported = list(doc, "token_endpoint_auth_methods_supported");
    m.id_token_signing_alg_values_supported = list(doc, "id_token_signing_alg_values_supported");
    m.raw = std::move(doc);
    return m;
}

OAuthConfig config_from_metadata(const ProviderMetadata& m, const std::string& client_id, const std::string& client_secret) {
    // Providers that do not advertise PKCE methods at all are given the benefit of the doubt.
    if (!m.code_challenge_methods_supported.empty() && !contains(m.code_challenge_methods_supported, "S256")) {
        throw std::runtime_error("The provider does not support PKCE with S256");
    }

    OAuthConfig c;
    c.client_id = client_id;
    c.client_secret = client_secret;
    c.authorization_endpoint = m.authorization_endpoint;
    c.token_endpoint = m.token_endpoint;
    c.issuer = m.issuer;
    c.jwks_uri = m.jwks_uri;
    c.userinfo_endpoint = m.userinfo_endpoint;
    c.revocation_endpoint = m.revocation_endpoint;
    c.introspection_endpoint = m.introspection_endpoint;
    c.end_session_endpoint = m.end_session_endpoint;
    c.device_authorization_endpoint = m.device_authorization_endpoint;
    c.pushed_authorization_request_endpoint = m.pushed_authorization_request_endpoint;
    c.require_pushed_authorization_requests = m.require_pushed_authorization_requests;
    c.authorization_response_iss_required = m.authorization_response_iss_parameter_supported;

    if (client_secret.empty()) {
        c.client_auth = ClientAuthMethod::None;
    } else if (!m.token_endpoint_auth_methods_supported.empty() &&
               !contains(m.token_endpoint_auth_methods_supported, "client_secret_post") &&
               contains(m.token_endpoint_auth_methods_supported, "client_secret_basic")) {
        c.client_auth = ClientAuthMethod::SecretBasic;
    } else {
        c.client_auth = ClientAuthMethod::SecretPost;
    }
    return c;
}

}  // namespace ccppoauth2
