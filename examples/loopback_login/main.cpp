// Interactive PKCE login: opens your browser, waits for the redirect, prints the token.
// Configured through OAUTH_* environment variables, see ../common/env_options.hpp.
//
// Register http://127.0.0.1/callback style redirects with your provider
// (Google "Desktop app" clients accept any loopback port).

#include <iostream>

#include "../common/env_options.hpp"

int main() {
    using namespace ccppoauth2;

    try {
        PkceFlowOptions options = examples::pkce_options_from_env();
        if (options.config.client_id.empty()) {
            std::cerr << "Set OAUTH_CLIENT_ID first.\n";
            return 2;
        }

        const TokenResponse token = run_pkce_login(options);
        std::cout << "token_type : " << token.token_type << "\n"
                  << "expires_in : " << token.expires_in << "\n"
                  << "scope      : " << token.scope.value_or("(none)") << "\n"
                  << "access     : " << token.access_token.substr(0, 8) << "... (truncated)\n"
                  << "refresh    : " << (token.refresh_token ? "yes" : "no") << "\n";
        if (token.id_token) {
            const bool verified = token.id_token_claims.has_value();
            if (const auto claims = verified ? token.id_token_claims : parse_jwt_payload(*token.id_token)) {
                std::cout << "id_token   : sub=" << claims->value("sub", "") << " email=" << claims->value("email", "")
                          << (verified ? "  (verified)" : "  (NOT verified; set OAUTH_ISSUER to enable validation)") << "\n";
            }
        }
    } catch (const OAuthError& e) {
        std::cerr << "OAuth error: " << e.what() << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Login failed: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
