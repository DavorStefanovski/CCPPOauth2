# Troubleshooting

## The browser login

**The browser does not open.**
There may be no browser on this machine (SSH session, container). Set `options.flow.open_browser` to print the URL and open it on the same machine, or forward the loopback port. With `open_private_browser`, make sure Edge, Chrome or Firefox is installed.

**`std::runtime_error` after five minutes.**
The user did not finish in time. Raise `options.flow.login_timeout` if you need longer. It can also mean the browser could not reach the redirect: a firewall blocking the loopback port, or a browser extension or policy blocking `http://127.0.0.1`.

**"redirect_uri_mismatch" or "invalid redirect" on the provider's page.**
The provider matches the redirect URI exactly and the library's is not registered. Look at the `redirect_uri` parameter in the URL the browser opens, and register that. For a fixed URI, set `flow.port`, `flow.callback_path`, `flow.redirect_host` and TLS as described in [exact redirect URIs](sso-provider.md#registered-with-an-exact-redirect-uri).

**The browser shows a certificate warning when it comes back.**
Expected with a self-signed certificate for an `https://localhost` redirect. Click through it; the login completes. Use a trusted local certificate (for example from `mkcert`) to avoid it.

**Port already in use (error while binding).**
You pinned a port and something else holds it, often an earlier run that has not exited. On Windows:

```powershell
Get-NetTCPConnection -LocalPort 9000 -State Listen
Stop-Process -Name sso_user -Force
```

**"OAuth state mismatch".**
A redirect arrived that does not belong to this login attempt. Usually an old browser tab from an earlier attempt hit your pinned port. Close old sign-in tabs and try again. If it happens on a clean attempt, treat it as suspicious and do not retry in a loop.

**"OAuth redirect came from a different issuer".**
The redirect's `iss` differs from `config.issuer`. Check you configured the right provider. If you set `issuer` by hand, it must match the provider's value exactly (discovery does it for you).

## Token errors

**`OAuthError`: `invalid_client`.**
The provider did not accept your client authentication. Check whether it needs a secret, and which method it supports (`token_endpoint_auth_methods_supported` in its discovery document). Google desktop clients need the `client_secret`.

**`OAuthError`: `invalid_grant` while logging in.**
The code was used already or expired, or the `redirect_uri` sent to the token endpoint differs from the one in the authorization request. The library sends the same one; check for a proxy or tool that rewrites the redirect.

**`OAuthError`: `invalid_grant` on refresh.**
The refresh token expired, was revoked, or was already used (rotation). `SsoProvider` handles this itself: it deletes the session and the next `get_user()` opens the browser.

**`OAuthError`: `invalid_scope`.**
You asked for a scope the client may not request. The provider's `scopes_supported` lists the valid ones.

**No refresh token in the response.**
Request the scope your provider uses for it (usually `offline_access`) and make sure the client is allowed to use refresh tokens. Google additionally wants `access_type=offline`, and only issues a refresh token on first consent:

```cpp
options.flow.extra_authorization_params = {{"access_type", "offline"}, {"prompt", "consent"}};
```

**`OAuthError`: `invalid_token` from `fetch_user_info()`.**
The access token expired or was revoked. Call `sso.get_user()` for a fresh one, or `sso.sign_in()` if the session is dead.

## ID token validation (`JwtError`)

| Message contains | Cause and fix |
| --- | --- |
| `issuer mismatch` | `config.issuer` differs from the token's `iss`. Use `discover_config`, or copy the issuer from the provider's discovery document exactly (trailing slashes count) |
| `not issued for this client (aud)` | The token is for another client id. Check `client_id` |
| `has expired` | The token is old or your clock is wrong. The library allows two minutes of skew; sync your system time |
| `nonce does not match` | The token does not belong to this login attempt. Never reuse tokens across logins |
| `signature is invalid` | The token was not signed by the published key, or was altered. Check `jwks_uri` |
| `No signing key for kid` | The provider's key set lacks the key the token names. The library already re-downloaded the set once; check `jwks_uri` is the right one |
| `algorithm not accepted` | The provider signs with something other than RS/PS/ES 256-512 (for example EdDSA or HS256). These are deliberately unsupported |
| `no id_token, but validation is required` | You set `Required` but did not request the `openid` scope, or the provider returned none |

To get past a provider that cannot satisfy validation while you investigate, `IdTokenValidation::Off` skips it (`options.flow.id_token_validation`). Do not ship that for decisions that depend on identity.

## The stored session

**It opens the browser every time.**
Either no refresh token was issued (see above), the stored one was rejected, or the `service` or `account` differs between runs. A changed `client_id` or authorization endpoint changes the default account name, which starts a new session. Check what is stored with `cmdkey /list` (Windows) and `scripts/show_stored_user.bat`.

**It makes a network request on every call.**
The access token is expired or within `refresh_skew` (default 60 s) of expiring. If your provider issues access tokens that live 60 s or less, every call refreshes. Lower `options.refresh_skew`.

**`SecretStoreError`: "This build has no OS credential store backend".**
A Linux build without libsecret. Install `libsecret-1-dev`, delete the build folder and configure again. Or use another store: `options.store = std::make_shared<MemorySecretStore>();`.

**`SecretStoreError` from the Secret Service (Linux).**
No keyring is running or it is locked: a headless server, a container, an SSH session without a desktop. Unlock the keyring, start one (for example `gnome-keyring-daemon`), or pass a different `SecretStore`.

**I want to wipe a session.**
`sso.sign_out()` from code, `scripts/forget_stored_user.bat` on Windows, or delete the `<service>/<account>` entries by hand.

**"Timed out waiting for another process that is refreshing the same session".**
Another program holds the session lock for more than two minutes. Find and stop it; it is likely hung inside a login.

## Network

**Behind a corporate proxy.**
Set `options.flow.http.proxy` or the `HTTPS_PROXY` / `HTTP_PROXY` environment variables (and `NO_PROXY` for internal hosts). Only `http://` proxies are supported, with Basic authentication.

**TLS errors behind a "TLS inspecting" proxy.**
The proxy re-signs HTTPS traffic with a company certificate. Install that certificate into the operating system's trust store (the library uses it), or point `options.flow.http.ca_file` at a PEM bundle that includes it. Certificate checking cannot be switched off.

**Discovery fails with an issuer mismatch.**
The issuer you passed must be exactly the one in the provider's document, normally without a trailing path. Open `<issuer>/.well-known/openid-configuration` in a browser and copy its `issuer` value.

## Building and running

**CMake: "The current CMakeCache.txt directory ... is different than the directory ... where CMakeCache.txt was created".**
The `build/` folder was created before the project folder moved or was renamed. Delete `build/` and run `cmake --preset default` again.

**`cmake --preset default` cannot find the toolchain.**
`VCPKG_ROOT` is not set. Point it at your vcpkg checkout.

**"libssl-3-x64.dll was not found" when running an executable.**
The OpenSSL DLLs from vcpkg must sit next to the executable. Build with the vcpkg toolchain file, which copies them, or copy them from `build/vcpkg_installed/<triplet>/bin` (or `.../debug/bin` for Debug builds).

**A console program closes immediately when double-clicked.**
It prints a message and exits, and Windows closes the window. Run it from a terminal, or use the `.bat` launchers in `scripts/`, which keep the window open. The example programs also need their `OAUTH_*` environment variables, which a double-click does not provide.
