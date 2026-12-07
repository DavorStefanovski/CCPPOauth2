// "Who is the current user?" backed by the OS credential store.
//
//   sso_user                    print the signed-in user; log in only if there is no usable stored session
//   sso_user --userinfo         also call the provider's UserInfo endpoint
//   sso_user --logout           revoke the refresh token at the provider and forget the stored session
//   sso_user --end-session-url  print the URL that ends the provider's browser session
//
// Configured through OAUTH_* environment variables (see ../common/env_options.hpp) plus
//   SSO_SERVICE   credential-store service name (default: ccppoauth2-example)
//   OAUTH_LOGIN   "device" = show a code to enter on another device instead of opening a browser

#include <cstring>
#include <iostream>

#include "../common/env_options.hpp"
#include "ccppoauth2/sso_provider.hpp"

namespace {
bool has_flag(int argc, char** argv, const char* flag) {
    for (int i = 1; i < argc; ++i) if (std::strcmp(argv[i], flag) == 0) return true;
    return false;
}
}  // namespace

int main(int argc, char** argv) {
    using namespace ccppoauth2;

    try {
        SsoOptions options;
        options.flow = examples::pkce_options_from_env();
        options.service = examples::env("SSO_SERVICE", "ccppoauth2-example");
        if (options.flow.config.client_id.empty()) {
            std::cerr << "Set OAUTH_CLIENT_ID first.\n";
            return 2;
        }
        if (examples::env("OAUTH_LOGIN") == "device") options.login_method = LoginMethod::DeviceCode;

        SsoProvider sso(options);

        if (has_flag(argc, argv, "--logout")) {
            const bool revoked = sso.sign_out();
            std::cout << "Signed out (stored session removed)."
                      << (revoked ? "" : " The refresh token could NOT be revoked at the provider.") << "\n";
            return 0;
        }
        if (has_flag(argc, argv, "--end-session-url")) {
            if (const auto url = sso.end_session_url()) {
                std::cout << *url << "\n";
                return 0;
            }
            std::cerr << "No stored session, or the provider has no end_session_endpoint.\n";
            return 1;
        }

        const bool had_session = sso.has_stored_session();
        const User user = sso.get_user();

        std::cout << (had_session ? "Signed in from the credential store" : "Signed in through the browser") << "\n"
                  << "subject    : " << user.subject << "\n"
                  << "name       : " << user.name << "\n"
                  << "email      : " << user.email << "\n"
                  << "username   : " << user.preferred_username << "\n"
                  << "id_token   : " << (user.id_token_verified ? "verified (signature, issuer, audience, expiry, nonce)"
                                                                 : "NOT verified (no issuer/jwks_uri configured, set OAUTH_ISSUER)")
                  << "\n"
                  << "scope      : " << user.scope << "\n"
                  << "access     : " << user.access_token.substr(0, 8) << "... (truncated)\n"
                  << "expires in : "
                  << std::chrono::duration_cast<std::chrono::seconds>(user.access_token_expires_at -
                                                                      std::chrono::system_clock::now())
                         .count()
                  << " s\n"
                  << "refresh    : " << (user.refresh_token ? "yes" : "no") << "\n"
                  << "stored as  : " << sso.service() << " / " << sso.account() << "\n";

        if (has_flag(argc, argv, "--userinfo")) {
            std::cout << "userinfo   : " << sso.fetch_user_info().dump() << "\n";
        }
    } catch (const OAuthError& e) {
        std::cerr << "OAuth error: " << e.what() << (e.error_uri().empty() ? "" : " (" + e.error_uri() + ")") << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Failed: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
