#pragma once

#include <chrono>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ccppoauth2.hpp"
#include "ccppoauth2/http_client.hpp"

namespace ccppoauth2 {

/// A token is malformed, signed with an unacceptable algorithm or key, has a bad signature,
/// or fails a claim check (issuer, audience, expiry, nonce).
class JwtError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// The token names a key id that is not in the key set (the provider may have rotated its keys).
class JwtUnknownKeyError : public JwtError {
public:
    using JwtError::JwtError;
};

/// A JSON Web Key (RFC 7517), the public half of a provider's signing key.
struct Jwk {
    std::string kty;  ///< "RSA" or "EC"
    std::string kid;
    std::string alg;  ///< optional pin, e.g. "RS256"
    std::string use;  ///< "sig" / "enc" / ""
    std::string crv;  ///< EC: "P-256", "P-384", "P-521"
    std::string n, e; ///< RSA modulus / exponent, base64url
    std::string x, y; ///< EC coordinates, base64url
};

class Jwks {
public:
    /// Parses {"keys":[...]}. Keys of unsupported types are skipped.
    static Jwks parse(const nlohmann::json& document);

    const std::vector<Jwk>& keys() const { return keys_; }
    /// The key with this kid; when @p kid is empty, the only signing key if there is exactly one.
    const Jwk* find(const std::string& kid) const;

private:
    std::vector<Jwk> keys_;
};

/// Algorithms accepted by default. HS* and "none" are never accepted: the provider's public keys
/// must not be usable as an HMAC secret.
std::vector<std::string> default_jwt_algorithms();

/**
 * @brief Verify a compact JWS signature and return the payload. Does not look at any claim.
 * @param allowed_algs the "alg" header must be one of these AND match the key's type.
 * @throws JwtError
 */
nlohmann::json verify_jwt_signature(const std::string& jwt, const Jwks& keys,
                                    const std::vector<std::string>& allowed_algs = default_jwt_algorithms());

/**
 * @brief Create a compact JWS.
 * @param alg RS256, RS384, RS512, PS256, ES256 or ES384 (must fit the key).
 * @param private_key_pem PEM private key.
 * @throws JwtError on an unsupported algorithm or unusable key.
 */
std::string sign_jwt(const nlohmann::json& header, const nlohmann::json& claims, const std::string& alg,
                     const std::string& private_key_pem);

struct IdTokenRules {
    std::string issuer;    ///< required "iss"
    std::string audience;  ///< the client_id; must be in "aud"
    std::string nonce;     ///< when non-empty the token must carry exactly this "nonce"
    std::chrono::seconds leeway{120};  ///< clock skew allowed on exp/iat/nbf
    std::optional<std::chrono::system_clock::time_point> now;  ///< for tests
};

/// OIDC Core 3.1.3.7 claim checks (iss, aud/azp, exp, iat, nbf, nonce). Signature is not checked here.
/// @throws JwtError
void check_id_token_claims(const nlohmann::json& claims, const IdTokenRules& rules);

/**
 * @brief Validates ID tokens for one provider/client: fetches and caches the JWKS from config.jwks_uri,
 *        checks the signature, then the claims.
 *
 * Re-fetches the key set (at most every 10 s) when a token names an unknown key id, which is how
 * providers rotate keys. Thread-safe.
 */
class IdTokenVerifier {
public:
    /// @param refetch_cooldown minimum time between key set downloads triggered by unknown key ids.
    /// @throws std::invalid_argument if config.issuer or config.jwks_uri is empty.
    IdTokenVerifier(OAuthConfig config, HttpClientOptions http = {},
                    std::chrono::seconds refetch_cooldown = std::chrono::seconds(10));

    /// @param expected_nonce the nonce sent in the authorization request; empty = do not check
    ///        (use for refresh responses).
    /// @return the verified claims. @throws JwtError, std::runtime_error (JWKS download failed)
    nlohmann::json verify(const std::string& id_token, const std::string& expected_nonce = {});

private:
    void refresh_keys();

    OAuthConfig config_;
    HttpClient http_;
    std::chrono::seconds cooldown_;
    std::mutex mutex_;
    Jwks keys_;
    std::chrono::steady_clock::time_point fetched_at_{};
    bool fetched_ = false;
};

}  // namespace ccppoauth2
