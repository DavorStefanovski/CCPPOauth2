#pragma once

#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "ccppoauth2/pkce_flow.hpp"

namespace ccppoauth2 {

/// The provider's answer to a device authorization request (RFC 8628 3.2).
struct DeviceAuthorization {
    std::string device_code;
    std::string user_code;                                ///< What the user types on the other device.
    std::string verification_uri;                         ///< Where they type it.
    std::optional<std::string> verification_uri_complete; ///< Same page with the code filled in (good for a QR code).
    std::chrono::seconds expires_in{600};
    std::chrono::seconds interval{5};                     ///< Minimum time between polls.
};

struct DeviceFlowOptions {
    OAuthConfig config;                 ///< Needs device_authorization_endpoint and token_endpoint.
    std::vector<std::string> scopes;    ///< Overrides config.default_scopes when non-empty.
    std::vector<std::pair<std::string, std::string>> extra_params;

    /// Tell the user what to do. Defaults to printing "visit <uri> and enter <code>" on stderr.
    std::function<void(const DeviceAuthorization&)> show_instructions;
    /// Waits between polls. Defaults to std::this_thread::sleep_for; replace it in tests.
    std::function<void(std::chrono::seconds)> sleep;

    IdTokenValidation id_token_validation = IdTokenValidation::Auto;
    HttpClientOptions http;
};

/// Step 1: obtain a device and user code. @throws OAuthError, std::runtime_error, std::invalid_argument
DeviceAuthorization start_device_authorization(const HttpClient& http, const OAuthConfig& config,
                                               const std::vector<std::string>& scopes = {},
                                               const std::vector<std::pair<std::string, std::string>>& extra_params = {});

/**
 * @brief Step 2: poll the token endpoint until the user approves, denies, or the code expires.
 *        Honours "authorization_pending" (keep waiting) and "slow_down" (add 5 s to the interval).
 * @throws OAuthError access_denied / expired_token / anything else the server reports;
 *         std::runtime_error on transport errors.
 */
TokenResponse poll_device_token(const HttpClient& http, const OAuthConfig& config, const DeviceAuthorization& auth,
                                const std::function<void(std::chrono::seconds)>& sleep = {});

/**
 * @brief The whole device flow: for machines without a browser (SSH sessions, containers, consoles).
 *        The user approves on any other device. The ID token, if any, is validated like in run_pkce_login
 *        (without a nonce; the device flow has none).
 */
TokenResponse run_device_login(DeviceFlowOptions options);

}  // namespace ccppoauth2
