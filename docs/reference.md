# Reference

Everything you need for `SsoProvider` with a browser login. Names are in namespace `ccppoauth2`.

## Headers

| Header | Gives you |
| --- | --- |
| `ccppoauth2/sso_provider.hpp` | `SsoProvider`, `SsoOptions`, `User` |
| `ccppoauth2/discovery.hpp` | `discover_config`, `discover_provider` (OpenID discovery) |
| `ccppoauth2/pkce_flow.hpp` | `PkceFlowOptions` (browser settings), `OAuthError`, `IdTokenValidation`, `open_system_browser`, `open_private_browser` |
| `ccppoauth2/jwt.hpp` | `JwtError` |
| `ccppoauth2/secret_store.hpp` | `SecretStore`, `MemorySecretStore`, `SecretStoreError` |
| `ccppoauth2/http_client.hpp` | `HttpClient`, `HttpClientOptions` |
| `ccppoauth2.hpp` | `OAuthConfig`, `config::Google()` |

## Exceptions

| Type | Derives from | Meaning |
| --- | --- | --- |
| `OAuthError` | `std::runtime_error` | The provider answered with an OAuth error. `error()` (e.g. `access_denied`, `invalid_grant`, `invalid_client`), `description()`, `error_uri()` |
| `JwtError` | `std::runtime_error` | A token is malformed, badly signed or fails a claim check |
| `SecretStoreError` | `std::runtime_error` | The credential store is missing, locked or failed |
| `std::invalid_argument` | | Misconfiguration: a missing endpoint, a non-loopback bind address, a malformed URL, `Required` validation without an issuer |
| `std::runtime_error` (or a class derived from it) | | Everything else at run time: network failure, timeout waiting for the user, `state` or issuer mismatch, discovery or UserInfo problems |

## `SsoOptions`

| Field | Default | Purpose |
| --- | --- | --- |
| `flow` | | A `PkceFlowOptions`: the provider config and all browser settings (next table) |
| `store` | the OS credential store | Any `SecretStore` |
| `service` | `"ccppoauth2"` | Credential-store service name. Use your application's name |
| `account` | `<client_id>@<authorization_endpoint>` | Credential-store account name |
| `refresh_skew` | 60 s | A token this close to expiry is refreshed |
| `revoke_on_sign_out` | `true` | Revoke the refresh token at the provider on `sign_out()` |

## `SsoOptions::flow` (`PkceFlowOptions`)

| Field | Default | Purpose |
| --- | --- | --- |
| `config` | | The `OAuthConfig`, usually from `discover_config` |
| `scopes` | empty (= `config.default_scopes`) | Scopes to request |
| `extra_authorization_params` | empty | Extra query parameters such as `prompt` or `login_hint` |
| `id_token_validation` | `Auto` | `Auto`, `Required`, `Off`. See [Security](security.md) |
| `bind_address` | `127.0.0.1` | Loopback address to listen on |
| `port` | `0` (free port) | Pin when the redirect URI is registered exactly |
| `callback_path` | `/callback` | Redirect path |
| `redirect_host` | empty | Host name used in the redirect URI |
| `tls_cert_file`, `tls_key_file` | empty | Serve the redirect over HTTPS (PEM) |
| `login_timeout` | 300 s | How long to wait for the user |
| `open_browser` | system browser | `std::function<void(const std::string& url)>` |
| `success_html`, `error_html` | short built-in pages | Shown in the browser tab after the redirect |
| `http` | defaults | `HttpClientOptions`, also used for refresh, revocation and UserInfo |

## `OAuthConfig`

`discover_config` fills all of these. Set them by hand only when the provider has no discovery document.

| Field | Purpose |
| --- | --- |
| `client_id`, `client_secret` | From your app registration. The secret is optional |
| `authorization_endpoint`, `token_endpoint` | The two required endpoints |
| `default_scopes` | Used when `flow.scopes` is empty |
| `issuer`, `jwks_uri` | With both set, ID tokens are validated |
| `userinfo_endpoint` | For `fetch_user_info()` |
| `revocation_endpoint` | For the revocation in `sign_out()` |
| `end_session_endpoint` | For `end_session_url()` |

`redirect_uri` is set for you by the login.

## `User`

| Field | Meaning |
| --- | --- |
| `subject` | The stable user id at the provider (`sub`) |
| `name`, `email`, `preferred_username` | Matching claims, or empty strings |
| `claims` | All ID token claims (`nlohmann::json`) |
| `id_token_verified` | The ID token was validated |
| `access_token`, `refresh_token`, `id_token`, `scope` | As issued |
| `access_token_expires_at` | When the access token stops working. `access_token_expired(skew)` tells you if it has |

## `SsoProvider` methods

| Method | Does |
| --- | --- |
| `try_get_user()` | Stored session, refreshed if needed. Never opens a browser. `nullopt` if the user must sign in |
| `get_user()` | `try_get_user()`, else `sign_in()` |
| `sign_in()` | Always runs the browser login and replaces the stored session |
| `sign_out()` | Revokes the refresh token (if possible), deletes the session. Returns `false` if revocation failed |
| `has_stored_session()` | Whether something is stored (it may still need refreshing). No network |
| `fetch_user_info()` | UserInfo JSON, subject-checked |
| `end_session_url(redirect)` | URL that ends the provider's browser session, or `nullopt` |
| `service()`, `account()` | The names under which the session is stored |

## `HttpClientOptions`

Set through `options.flow.http`.

| Field | Default | Purpose |
| --- | --- | --- |
| `timeout` | 30 s | Per phase: connect, handshake, write, read |
| `ca_file` | empty (OS trust store) | PEM bundle of trusted CAs |
| `user_agent` | `ccppoauth2/0.1` | |
| `proxy` | empty | `http://[user:password@]host:port` |
| `use_environment_proxy` | `true` | Honour `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower case) when `proxy` is empty |
| `get_retries` | 2 | Extra attempts for GET on transport errors and 502/503/504 |
| `retry_backoff` | 250 ms | Doubles with every retry |

## `SecretStore` interface

To store sessions in your own place, implement three methods and pass it as `SsoOptions::store`:

```cpp
class MyStore : public ccppoauth2::SecretStore {
public:
    void set(const std::string& service, const std::string& account, const std::string& secret) override;
    std::optional<std::string> get(const std::string& service, const std::string& account) override;  // nullopt if absent
    void remove(const std::string& service, const std::string& account) override;                      // absent is not an error
};
```

Implementations must be thread-safe, and should throw `SecretStoreError` on backend failures.

## Environment variables used by the examples

Read by `examples/sso_user` (see `examples/common/env_options.hpp`). The library itself reads only the proxy variables.

| Variable | Meaning |
| --- | --- |
| `OAUTH_CLIENT_ID` | Required |
| `OAUTH_CLIENT_SECRET` | Optional |
| `OAUTH_ISSUER` | OpenID discovery; fills in endpoints and turns on ID token validation |
| `OAUTH_AUTH_ENDPOINT`, `OAUTH_TOKEN_ENDPOINT` | Explicit endpoints (override discovery). Default: Google |
| `OAUTH_SCOPES` | Space separated. Default `openid profile email` |
| `OAUTH_PORT`, `OAUTH_CALLBACK_PATH`, `OAUTH_REDIRECT_HOST` | Redirect settings |
| `OAUTH_TLS_CERT`, `OAUTH_TLS_KEY` | Serve the redirect over HTTPS |
| `OAUTH_PRIVATE` | `1` opens a private (incognito/InPrivate) window |
| `OAUTH_PROMPT` | Extra `prompt` parameter, e.g. `login` |
| `OAUTH_ID_TOKEN` | `required` or `off` |
| `SSO_SERVICE` | Credential-store service name |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Used by the library's HTTP client |
