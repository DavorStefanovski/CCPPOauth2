#pragma once

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ccppoauth2/pkce_flow.hpp"

namespace ccppoauth2 {

// Calls to the provider's other endpoints. Each needs the matching OAuthConfig field (usually filled in
// by discover_provider) and throws std::invalid_argument when it is empty. Client authentication
// (secret, Basic, private_key_jwt) follows OAuthConfig::client_auth.

/**
 * @brief Revoke a refresh or access token (RFC 7009). Revoking an already invalid token succeeds.
 * @param token_type_hint "refresh_token", "access_token" or empty.
 * @throws OAuthError, std::runtime_error
 */
void revoke_token(const HttpClient& http, const OAuthConfig& config, const std::string& token,
                  const std::string& token_type_hint = {});

/**
 * @brief Ask the provider about a token (RFC 7662). Returns the JSON answer; check ["active"].
 * @throws OAuthError, std::runtime_error
 */
nlohmann::json introspect_token(const HttpClient& http, const OAuthConfig& config, const std::string& token,
                                const std::string& token_type_hint = {});

/**
 * @brief OIDC UserInfo request with a Bearer access token.
 * @param expected_subject when non-empty, the answer's "sub" must equal it (OIDC Core 5.3.2: use the
 *        subject of the verified ID token) or std::runtime_error is thrown.
 * @throws OAuthError (e.g. invalid_token), std::runtime_error
 */
nlohmann::json fetch_userinfo(const HttpClient& http, const OAuthConfig& config, const std::string& access_token,
                              const std::string& expected_subject = {});

/**
 * @brief Client credentials grant (RFC 6749 4.4): a token for the application itself, no user involved.
 *        Needs a confidential client (secret or private_key_jwt).
 */
TokenResponse request_client_credentials_token(const HttpClient& http, const OAuthConfig& config,
                                               const std::vector<std::string>& scopes = {});

/**
 * @brief URL to open in the browser to end the provider's session (OIDC RP-Initiated Logout 1.0).
 * @param id_token_hint the user's ID token, so the provider knows whom to log out without asking.
 * @param post_logout_redirect_uri must be registered with the provider; empty = none.
 * @throws std::invalid_argument if config.end_session_endpoint is empty.
 */
std::string build_end_session_url(const OAuthConfig& config, const std::string& id_token_hint = {},
                                  const std::string& post_logout_redirect_uri = {}, const std::string& state = {});

}  // namespace ccppoauth2
