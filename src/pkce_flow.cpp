#include "ccppoauth2/pkce_flow.hpp"

#include <algorithm>

#include <nlohmann/json.hpp>

#include "ccppoauth2/jwt.hpp"
#include "ccppoauth2/loopback_server.hpp"
#include "oauth_internal.hpp"

namespace ccppoauth2 {

namespace {

// Avoid leaking how many leading characters matched.
bool constant_time_equals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::string param(const LoopbackServer::Params& params, const char* key) {
    const auto it = params.find(key);
    return it == params.end() ? std::string{} : it->second;
}

std::string html_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default: out += c;
        }
    }
    return out;
}

bool can_validate_id_token(const OAuthConfig& config) { return !config.issuer.empty() && !config.jwks_uri.empty(); }

// RFC 9126: push the authorization parameters to the provider, then only reference them by request_uri.
std::string push_authorization_request(const HttpClient& http, const OAuthConfig& config,
                                       const std::string& authorization_url,
                                       const std::vector<std::pair<std::string, std::string>>& extras) {
    internal::Form form;
    const auto query = authorization_url.substr(authorization_url.find('?') + 1);
    for (const auto& [key, value] : parse_query_params(query)) {
        if (key != "client_id") form.emplace_back(key, value);  // added by client authentication below
    }
    for (const auto& kv : extras) form.push_back(kv);

    Headers headers;
    internal::apply_client_authentication(config, config.pushed_authorization_request_endpoint, form, headers);
    const bool has_client_id = std::any_of(form.begin(), form.end(), [](const auto& kv) { return kv.first == "client_id"; });
    if (!has_client_id) form.emplace_back("client_id", config.client_id);

    const HttpResponse res =
        http.post_form(config.pushed_authorization_request_endpoint, internal::encode_form(form), std::move(headers));
    if (!res.ok()) internal::throw_endpoint_error(res, "Pushed authorization request endpoint");

    std::string request_uri;
    try {
        request_uri = nlohmann::json::parse(res.body).at("request_uri").get<std::string>();
    } catch (const nlohmann::json::exception&) {
        throw std::runtime_error("Pushed authorization response has no request_uri");
    }
    return config.authorization_endpoint + "?client_id=" + detail::url_encode(config.client_id) +
           "&request_uri=" + detail::url_encode(request_uri);
}

}  // namespace

TokenResponse exchange_code(const HttpClient& http,
                            const OAuthConfig& config,
                            const std::string& authorization_code,
                            const std::string& code_verifier) {
    internal::Form form{{"grant_type", "authorization_code"},
                        {"code", authorization_code},
                        {"redirect_uri", config.redirect_uri},
                        {"code_verifier", code_verifier}};
    return internal::parse_token_endpoint_reply(internal::post_authenticated(http, config, config.token_endpoint, std::move(form)));
}

TokenResponse refresh_access_token(const HttpClient& http,
                                   const OAuthConfig& config,
                                   const std::string& refresh_token,
                                   const std::vector<std::string>& scopes) {
    internal::Form form{{"grant_type", "refresh_token"}, {"refresh_token", refresh_token}};
    if (!scopes.empty()) {
        std::string joined;
        for (const auto& s : scopes) joined += (joined.empty() ? "" : " ") + s;
        form.emplace_back("scope", joined);
    }
    return internal::parse_token_endpoint_reply(internal::post_authenticated(http, config, config.token_endpoint, std::move(form)));
}

TokenResponse run_pkce_login(PkceFlowOptions options) {
    // 0. Refuse impossible configurations before a browser opens.
    if (options.id_token_validation == IdTokenValidation::Required && !can_validate_id_token(options.config)) {
        throw std::invalid_argument("ID token validation is required but OAuthConfig has no issuer / jwks_uri (use discover_provider)");
    }
    const bool use_par = options.pushed_authorization == ParMode::On ||
                         (options.pushed_authorization == ParMode::Auto && options.config.require_pushed_authorization_requests);
    if (use_par && options.config.pushed_authorization_request_endpoint.empty()) {
        throw std::invalid_argument("Pushed authorization requests are wanted but the config has no endpoint for them");
    }

    // 1. Listen first so the exact redirect_uri (including the port) is known.
    LoopbackServerOptions server_options;
    server_options.bind_address = options.bind_address;
    server_options.port = options.port;
    server_options.path = options.callback_path;
    server_options.redirect_host = options.redirect_host;
    server_options.tls_cert_file = options.tls_cert_file;
    server_options.tls_key_file = options.tls_key_file;
    LoopbackServer server(server_options);
    OAuthConfig config = options.config;
    config.redirect_uri = server.redirect_uri();
    const HttpClient http(options.http);

    // 2. PKCE verifier/challenge + state + nonce + authorization URL.
    const AuthorizationRequest auth = build_authorization_request(config, options.scopes, "S256");
    std::string url;
    if (use_par) {
        url = push_authorization_request(http, config, auth.authorization_url, options.extra_authorization_params);
    } else {
        url = auth.authorization_url;
        for (const auto& [key, value] : options.extra_authorization_params) {
            url += "&" + detail::url_encode(key) + "=" + detail::url_encode(value);
        }
    }

    // 3. Send the user to the authorization server.
    if (options.open_browser) {
        options.open_browser(url);
    } else {
        open_system_browser(url);
    }

    // 4. Wait for the redirect back to us.
    const auto params = server.wait_for_callback(
        options.login_timeout, [&](const LoopbackServer::Params& p) {
            if (p.count("code") && !p.count("error")) return options.success_html;
            std::string page = options.error_html;
            if (const auto e = param(p, "error"); !e.empty()) page += "<p>" + html_escape(e) + "</p>";
            return page;
        });

    // 5. Validate the redirect.
    if (!constant_time_equals(param(params, "state"), auth.state)) {
        throw std::runtime_error("OAuth state mismatch: the redirect did not originate from this login attempt");
    }
    // RFC 9207: the response says which server it came from, which defeats mix-up attacks.
    const std::string iss = param(params, "iss");
    if (!iss.empty() && !config.issuer.empty() && iss != config.issuer) {
        throw std::runtime_error("OAuth redirect came from a different issuer (" + iss + ")");
    }
    if (iss.empty() && config.authorization_response_iss_required) {
        throw std::runtime_error("OAuth redirect has no iss parameter, but the provider promises to send one");
    }
    if (const auto error = param(params, "error"); !error.empty()) {
        throw OAuthError(error, param(params, "error_description"), param(params, "error_uri"));
    }
    const std::string code = param(params, "code");
    if (code.empty()) {
        throw std::runtime_error("OAuth redirect did not contain an authorization code");
    }

    // 6. Swap the code (plus the PKCE verifier) for tokens.
    TokenResponse token = exchange_code(http, config, code, auth.code_verifier);

    // 7. Validate the ID token: signature, issuer, audience, expiry and the nonce from step 2.
    const bool validate = options.id_token_validation == IdTokenValidation::Required ||
                          (options.id_token_validation == IdTokenValidation::Auto && can_validate_id_token(config) &&
                           token.id_token.has_value());
    if (validate) {
        if (!token.id_token) throw JwtError("The token response has no id_token, but validation is required");
        token.id_token_claims = IdTokenVerifier(config, options.http).verify(*token.id_token, auth.nonce);
    }
    return token;
}

}  // namespace ccppoauth2
