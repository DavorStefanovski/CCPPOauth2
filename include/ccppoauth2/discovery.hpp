#pragma once

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ccppoauth2.hpp"
#include "ccppoauth2/http_client.hpp"

namespace ccppoauth2 {

/// OpenID Connect Discovery 1.0 provider metadata (the commonly used members).
struct ProviderMetadata {
    std::string issuer;
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string userinfo_endpoint;
    std::string jwks_uri;
    std::string revocation_endpoint;
    std::string introspection_endpoint;
    std::string end_session_endpoint;
    std::string device_authorization_endpoint;
    std::string pushed_authorization_request_endpoint;
    bool require_pushed_authorization_requests = false;
    bool authorization_response_iss_parameter_supported = false;
    std::vector<std::string> scopes_supported;
    std::vector<std::string> code_challenge_methods_supported;
    std::vector<std::string> token_endpoint_auth_methods_supported;
    std::vector<std::string> id_token_signing_alg_values_supported;
    nlohmann::json raw;  ///< The whole document, for members not modelled here.
};

/**
 * @brief Download and check <issuer>/.well-known/openid-configuration.
 * @param issuer e.g. "https://account.example.com" (a trailing slash is ignored).
 * @throws std::runtime_error on a transport failure, non-200 answer, malformed JSON, or when the
 *         document's "issuer" is not the one asked for (which would let one server vouch for another).
 */
ProviderMetadata discover_provider(const HttpClient& http, const std::string& issuer);

/**
 * @brief Build an OAuthConfig from provider metadata: endpoints, issuer and jwks_uri (so ID tokens get
 *        validated), plus a client authentication method the provider supports.
 * @param client_secret empty for a public client.
 * @throws std::runtime_error if the provider does not support S256 PKCE.
 */
OAuthConfig config_from_metadata(const ProviderMetadata& metadata, const std::string& client_id,
                                 const std::string& client_secret = {});

/// discover_provider + config_from_metadata.
inline OAuthConfig discover_config(const HttpClient& http, const std::string& issuer, const std::string& client_id,
                                   const std::string& client_secret = {}) {
    return config_from_metadata(discover_provider(http, issuer), client_id, client_secret);
}

}  // namespace ccppoauth2
