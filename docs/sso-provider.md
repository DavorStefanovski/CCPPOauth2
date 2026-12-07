# SsoProvider: the current user, signed in through a browser

`SsoProvider` answers "who is the current user?" for an app. The first time, the user signs in through their browser. After that the session is kept in the operating system's credential store, so the next start, and any other program that uses the same name, is signed in **without opening a browser**.

```cpp
SsoOptions options;
options.flow.config = discover_config(HttpClient(), "https://login.example.com", "my-client-id");
options.flow.scopes = {"openid", "profile", "email", "offline_access"};   // offline_access => silent sign-in later
options.service = "MyApp";                                                // name under which it is stored

SsoProvider sso(options);
User user = sso.get_user();           // stored session, else refresh, else browser login
std::cout << "hello " << user.name << " <" << user.email << ">\n";
```

Contents: [which call to use](#which-call-to-use) | [the User object](#the-user-object) | [calling an API](#calling-an-api) | [the browser login](#the-browser-login) | [signing out](#signing-out) | [UserInfo](#userinfo) | [where the session is stored](#where-the-session-is-stored) | [errors](#errors) | [testing](#testing-code-that-uses-ssoprovider)

## Which call to use

```mermaid
flowchart TD
    A["get_user()"] --> B{"Stored session?"}
    B -- No --> L["Browser login<br/>tokens saved, user returned"]
    B -- Yes --> C{"Access token still valid?<br/>(with 60 s to spare)"}
    C -- Yes --> R["Return the user<br/>no network"]
    C -- No --> D{"Refresh token?"}
    D -- No --> L
    D -- Yes --> E["Ask the provider for new tokens"]
    E -- OK --> S["Save, return the user"]
    E -- "invalid_grant<br/>(revoked or expired)" --> F["Forget the session"] --> L
    E -- "Network or server error" --> X["Throws<br/>the session is kept"]
```

| Call | Opens the browser? | Use it for |
| --- | --- | --- |
| `get_user()` | Only if there is no usable session | "I need a user", in a command-line tool, or before an API call |
| `try_get_user()` | Never. Returns `std::nullopt` when the user must sign in | Startup of a GUI app: decide between the main window and your own login screen |
| `sign_in()` | Always, even if a session exists | A "Sign in" or "Switch account" button |
| `has_stored_session()` | Never | A cheap hint (no network, no refresh): "Continue as ..." on a splash screen |
| `sign_out()` | Never | See [signing out](#signing-out) |

`get_user()` is `try_get_user()` plus the browser fallback. `has_stored_session()` can be `true` while `try_get_user()` returns `nullopt`, because the stored refresh token may have been revoked, and only the provider can tell.

A GUI app usually does this at startup:

```cpp
if (const auto user = sso.try_get_user()) {
    show_main_window(*user);
} else {
    show_login_screen();            // its button calls sso.sign_in() on a worker thread
}
```

When the network is needed: `get_user()` and `try_get_user()` touch the network only when the access token is expired or within `refresh_skew` (default 60 s) of expiring. If your provider issues access tokens that live 60 s or less, every call refreshes. Lower `options.refresh_skew` in that case.

## The User object

| Field | Meaning |
| --- | --- |
| `subject` | The stable id of the user at the provider (`sub`). Use this, not the email, as the key in your own database |
| `name`, `email`, `preferred_username` | The matching claims, or empty strings |
| `claims` | All ID token claims as JSON |
| `id_token_verified` | `true` when the ID token was validated (signature, issuer, audience, expiry, nonce). If `false`, treat `claims` as unverified input |
| `access_token` | Send as `Authorization: Bearer <token>` to your API |
| `refresh_token`, `id_token`, `scope` | As issued |
| `access_token_expires_at` | When the access token stops working |

`id_token_verified` is `true` whenever the provider config has an `issuer` and a `jwks_uri`, which `discover_config` and `config::Google()` supply. See [Security](security.md).

`claims` is a snapshot from the ID token at login (or at the last refresh, if the provider sent a new ID token). Use [`fetch_user_info()`](#userinfo) for current data.

## Calling an API

Access tokens are short-lived. Ask for the user **right before each use**. It is free while the token is good and refreshes it when it is not:

```cpp
std::string authorization_header(SsoProvider& sso) {
    return "Bearer " + sso.get_user().access_token;
}
```

Do not cache the token string yourself for long periods. A token you just received is good for at least `refresh_skew`.

## The browser login

When a login is needed, the library does the following:

1. It starts a listener on `127.0.0.1` and learns the exact `redirect_uri`.
2. It builds the authorization URL (with the PKCE challenge, `state` and, for `openid`, a `nonce`) and opens the browser.
3. The user signs in. The provider redirects the browser back to the listener.
4. It checks `state` (and `iss`, when present), exchanges the code for tokens, validates the ID token, and saves the session.
5. The browser tab shows "Login complete".

All browser settings live in `options.flow`.

### Choosing the browser window

By default the system's default browser opens. Two other options:

```cpp
// A private (incognito / InPrivate) window, so an existing browser session is not reused.
// Tries Edge, then Chrome, then Firefox. Useful when you test with several accounts.
options.flow.open_browser = [](const std::string& url) { open_private_browser(url); };
```

```cpp
// Anything else: print the URL, drive an embedded web view, script a test.
options.flow.open_browser = [](const std::string& url) {
    std::cout << "Open this address to sign in:\n" << url << "\n";
};
```

The launcher receives the full authorization URL. It does not need to wait; the library is already listening for the redirect. If the launcher throws, the login fails. The browser must run on the same machine as your program, because the redirect comes back to a loopback port there.

### Waiting time and extra parameters

```cpp
options.flow.login_timeout = std::chrono::seconds(180);   // default 300
options.flow.extra_authorization_params = {
    {"prompt", "login"},                 // force the sign-in page even if the browser has a session
    {"login_hint", "ada@example.com"},   // prefill the user name
};
```

### Redirect settings

The default redirect is `http://127.0.0.1:<random free port>/callback`. This is the standard loopback redirect for native apps (RFC 8252) and works with providers that accept any loopback port, such as Google "Desktop app" clients.

| Setting | Default | Purpose |
| --- | --- | --- |
| `flow.bind_address` | `127.0.0.1` | Must be a loopback address (the library refuses anything else) |
| `flow.port` | `0` (any free port) | Pin a port when the provider matches the redirect URI exactly |
| `flow.callback_path` | `/callback` | Path of the redirect URI |
| `flow.redirect_host` | empty (= `bind_address`) | Host written into the redirect URI, for example `localhost` |
| `flow.tls_cert_file`, `flow.tls_key_file` | empty | Serve the callback over HTTPS (PEM files) |

#### Registered with an exact redirect URI

Identity servers such as IdentityServer/Duende commonly register one exact URI, for example `https://localhost:9000/signin-oidc`. To match it:

```cpp
options.flow.port = 9000;
options.flow.callback_path = "/signin-oidc";
options.flow.redirect_host = "localhost";
options.flow.tls_cert_file = "C:/certs/localhost.pem";   // PEM certificate (chain)
options.flow.tls_key_file  = "C:/certs/localhost.key";   // PEM private key
```

Create a throwaway certificate for `localhost` with OpenSSL:

```powershell
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout localhost.key -out localhost.pem -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

A self-signed certificate makes the browser show a warning page when it is redirected back. Click through it: the redirect and its code have already reached the browser, and nothing leaves your machine. To avoid the warning, use a certificate your machine trusts (for example one made with `mkcert`). Keep such certificates out of version control. This repository's `.gitignore` already excludes `.certs/`.

If you pin a port, only one login can use it at a time.

## Signing out

```cpp
const bool revoked = sso.sign_out();
```

- The stored session is always deleted.
- If the provider has a revocation endpoint (discovery tells you) the refresh token is also **revoked at the provider** first, so a copy of it would be useless. The return value is `false` when that request failed, for example because the machine is offline. The local copy is gone either way.
- Set `options.revoke_on_sign_out = false` to only forget locally.
- This does not end the user's session at the provider's website. To do that, send the browser to the provider's logout page:

```cpp
if (const auto url = sso.end_session_url("https://app.example.com/signed-out")) {   // optional "come back to" address
    open_system_browser(*url);
}
```

Call `end_session_url` **before** `sign_out()`: it uses the stored ID token to tell the provider which session to end. The "come back to" address must be registered with the provider.

## UserInfo

```cpp
nlohmann::json info = sso.fetch_user_info();
```

`fetch_user_info()` always makes one request to the provider's UserInfo endpoint, using a fresh access token from `get_user()`. It differs from the `User` object:

| | `User` | `fetch_user_info()` |
| --- | --- | --- |
| Source | The ID token, saved at login | The provider's UserInfo endpoint, called now |
| Freshness | As of login or the last refresh | Current |
| Verification | Signature, issuer, audience, expiry, nonce | Not signed; trusted because it came over verified TLS, and its `sub` must equal the verified ID token's, otherwise it throws |
| Contents | Tokens and claims | Profile claims only |

Providers often put extra claims (`email_verified`, `groups`, `picture`) only on UserInfo. If the access token was revoked, the call throws `OAuthError` with `error() == "invalid_token"`. It needs `userinfo_endpoint` in the config, which discovery fills in. Base identity decisions on the verified `User`, and use UserInfo for extra profile details.

## Where the session is stored

| Platform | Store | Look at it |
| --- | --- | --- |
| Windows | Credential Manager ("Generic" credentials) | `cmdkey /list`, or Control Panel > Credential Manager |
| macOS | Keychain (generic password items) | Keychain Access app |
| Linux | Secret Service through libsecret (GNOME Keyring, KWallet, KeePassXC) | Seahorse, or `secret-tool` |

Entries are named `<service>/<account>`. The `service` is your `options.service`. The `account` defaults to `<client_id>@<authorization_endpoint>`, so a different provider or client never picks up another's session. Override `options.account` to keep several users of one app apart (for example one per profile).

On Windows a session is split over several credentials (`<name>`, `<name>#0`, `<name>#1`, ...) because one credential holds at most about 2.5 KB. This is invisible to your code.

What is stored: the access token and its expiry, the refresh token (if the provider issued one), the ID token and the verified claims. It is protected by the operating system for the current user, not against malware running as that user.

Without a refresh token the session lasts only until the access token expires, and the next call opens the browser again. Request `offline_access` (or your provider's equivalent) to get one.

> macOS and Linux backends are written but have not yet been compiled or tested. Windows is tested.

If the platform has no backend (a Linux build without libsecret) or the store is unreachable (no keyring on a headless server), `SsoProvider`'s constructor or its calls throw `SecretStoreError`. Choose a different store:

```cpp
options.store = std::make_shared<MemorySecretStore>();   // lives only as long as the process
```

or implement `SecretStore` (three methods: `set`, `get`, `remove`, see [Reference](reference.md#secretstore-interface)) to store sessions wherever you like.

### Helper scripts for Windows

The `scripts/` folder has small tools, preconfigured for the X-Rite UAT example but usable for any session through parameters:

| Script | Does |
| --- | --- |
| `show_stored_user.bat` | Prints the stored user (subject, name, email, expiry). No tokens are printed |
| `forget_stored_user.bat` | Deletes the stored session without contacting the provider |
| `run_sso_user.bat` | Runs `sso_user` with settings you edit at the top of the file (client id, issuer, scopes, service). Takes `--userinfo`, `--logout` and `--end-session-url` |
| `run_xrite_uat.bat` | Runs `sso_user` with the full X-Rite UAT settings. `-Logout` signs out |

Use `-Service` and `-Account` with the `.ps1` versions to point them at your own entries.

## Several programs, one session

Programs that use the same `service` and `account` share the session. Refreshing is guarded by a per-user lock, and the stored session is re-read after the lock is acquired. Providers that rotate refresh tokens (each token usable once) would otherwise sign one of two simultaneous programs out. You do not need to do anything.

## Errors

| Thrown by | Exception | Meaning | Session |
| --- | --- | --- | --- |
| `try_get_user`, `get_user` | `std::runtime_error` | Network failure | Kept; try again |
| `try_get_user`, `get_user` | `OAuthError` (not `invalid_grant`) | Provider trouble such as `temporarily_unavailable` | Kept |
| `try_get_user`, `get_user` | `JwtError` | The refreshed ID token failed validation | Kept |
| `sign_in`, `get_user` | `OAuthError` | The user denied access, or the provider refused | Unchanged |
| `sign_in`, `get_user` | `JwtError` | The login's ID token failed validation | Unchanged |
| `sign_in`, `get_user` | `std::runtime_error` | Timeout waiting for the user, port in use, state mismatch | Unchanged |
| any | `SecretStoreError` | The credential store failed | n/a |

An `invalid_grant` on refresh is not an error: the session is deleted and `try_get_user` returns `std::nullopt` (and `get_user` goes to the login).

## Testing code that uses SsoProvider

Give it a `MemorySecretStore` and replace the browser launcher, so no real browser, credential store or provider is involved:

```cpp
auto store = std::make_shared<MemorySecretStore>();

SsoOptions options;
options.flow.config = my_test_config;         // pointing at a fake provider on 127.0.0.1
options.store = store;
options.flow.open_browser = [](const std::string& url) {
    // Play the user: request the redirect URL that the provider would send the browser to.
    // The repository's tests do this with a small fake server, see test/test_sso.cpp.
};
```

The `test/` folder contains a scriptable fake HTTP server (`fake_server.hpp`) and throwaway key generation (`test_keys.hpp`) that you can copy for your own tests.
