// Shared by the examples: build PkceFlowOptions from OAUTH_* environment variables.
//
//   OAUTH_ISSUER         (optional; OpenID Connect discovery from <issuer>/.well-known/openid-configuration.
//                         Fills in the endpoints and turns on ID token validation. Explicit endpoints below win.)
//   OAUTH_CLIENT_ID      (required)
//   OAUTH_CLIENT_SECRET  (optional; Google "Web application" clients still need it)
//   OAUTH_AUTH_ENDPOINT  (default: Google)
//   OAUTH_TOKEN_ENDPOINT (default: Google)
//   OAUTH_SCOPES         (space separated; default: "openid profile email")
//   OAUTH_PORT           (optional; fixed loopback port, default: any free port)
//   OAUTH_CALLBACK_PATH  (optional; default: /callback)
//   OAUTH_PRIVATE        (optional; "1" = open an incognito/InPrivate window)
//   OAUTH_PROMPT         (optional; e.g. "login" to force re-authentication)
//   OAUTH_REDIRECT_HOST  (optional; e.g. localhost)
//   OAUTH_TLS_CERT / OAUTH_TLS_KEY (optional PEM files; serve the callback over https)
//   OAUTH_ID_TOKEN       (optional; "required" = fail unless the ID token validates, "off" = skip validation)
#pragma once

#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>

#include "ccppoauth2/discovery.hpp"
#include "ccppoauth2/pkce_flow.hpp"

namespace examples {

inline std::string env(const char* name, const std::string& fallback = {}) {
    const char* v = std::getenv(name);
    return v ? v : fallback;
}

/// @throws std::runtime_error if OAUTH_ISSUER is set and discovery fails.
inline ccppoauth2::PkceFlowOptions pkce_options_from_env() {
    using namespace ccppoauth2;

    PkceFlowOptions options;
    if (const auto issuer = env("OAUTH_ISSUER"); !issuer.empty()) {
        options.config = discover_config(HttpClient(options.http), issuer, env("OAUTH_CLIENT_ID"), env("OAUTH_CLIENT_SECRET"));
    } else {
        options.config = config::Google();
    }
    options.config.client_id = env("OAUTH_CLIENT_ID");
    options.config.client_secret = env("OAUTH_CLIENT_SECRET");
    if (const auto v = env("OAUTH_ID_TOKEN"); v == "required") {
        options.id_token_validation = IdTokenValidation::Required;
    } else if (v == "off") {
        options.id_token_validation = IdTokenValidation::Off;
    }
    if (auto v = env("OAUTH_AUTH_ENDPOINT"); !v.empty()) options.config.authorization_endpoint = v;
    if (auto v = env("OAUTH_TOKEN_ENDPOINT"); !v.empty()) options.config.token_endpoint = v;

    // Many servers (IdentityServer, Duende, ...) match redirect URIs exactly, so allow pinning the port.
    if (auto v = env("OAUTH_PORT"); !v.empty()) options.port = static_cast<std::uint16_t>(std::stoi(v));
    if (auto v = env("OAUTH_CALLBACK_PATH"); !v.empty()) options.callback_path = v;
    // For clients registered with e.g. https://localhost:9000/signin-oidc
    options.redirect_host = env("OAUTH_REDIRECT_HOST");
    options.tls_cert_file = env("OAUTH_TLS_CERT");
    options.tls_key_file = env("OAUTH_TLS_KEY");

    std::istringstream scopes(env("OAUTH_SCOPES", "openid profile email"));
    for (std::string s; scopes >> s;) options.scopes.push_back(s);

    // OAUTH_PROMPT=login asks the server to re-authenticate even if you already have a session.
    if (auto v = env("OAUTH_PROMPT"); !v.empty()) options.extra_authorization_params.push_back({"prompt", v});

    // OAUTH_PRIVATE=1 opens an incognito / InPrivate window instead of your normal browser session.
    const bool use_private = env("OAUTH_PRIVATE") == "1";

    // Also print the URL in case no browser can be launched (SSH session, container, ...).
    options.open_browser = [use_private](const std::string& url) {
        std::cout << "Opening your browser. If nothing happens, visit:\n" << url << "\n\n";
        try {
            if (use_private) {
                open_private_browser(url);
            } else {
                open_system_browser(url);
            }
        } catch (const std::exception& e) {
            std::cerr << "(could not launch a browser: " << e.what() << ")\n";
        }
    };
    return options;
}

}  // namespace examples
