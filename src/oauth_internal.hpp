#pragma once

// Helpers shared by the token, revocation, introspection, device and PAR code. Not installed.

#include <string>
#include <utility>
#include <vector>

#include "ccppoauth2/pkce_flow.hpp"

namespace ccppoauth2::internal {

using Form = std::vector<std::pair<std::string, std::string>>;

/// application/x-www-form-urlencoded
std::string encode_form(const Form& form);

/// Adds client credentials to @p form / @p headers according to config.client_auth.
/// @param audience the endpoint being called (the "aud" of a private_key_jwt assertion).
void apply_client_authentication(const OAuthConfig& config, const std::string& audience, Form& form, Headers& headers);

/// POST a form to @p url with client authentication applied.
HttpResponse post_authenticated(const HttpClient& http, const OAuthConfig& config, const std::string& url, Form form);

/// Parses an RFC 6749 5.2 error body. Throws OAuthError if there is one, otherwise runtime_error
/// "<what> returned HTTP <status>". Never returns.
[[noreturn]] void throw_endpoint_error(const HttpResponse& res, const char* what);

/// 2xx -> TokenResponse; anything else throws (see throw_endpoint_error).
TokenResponse parse_token_endpoint_reply(const HttpResponse& res);

}  // namespace ccppoauth2::internal
