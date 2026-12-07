# CCPPOAuth2 documentation

CCPPOAuth2 is a C++20 OAuth 2.0 / OpenID Connect **client** library for desktop apps. This guide covers one way of using it: **`SsoProvider` with a browser login**. The user signs in once through their browser, and the session is remembered in the operating system's credential store, so later runs need no browser.

## How it works

```mermaid
flowchart LR
    App["Your app<br/>sso.get_user()"] --> Store[("OS credential store")]
    Store -- "valid session" --> Done["User"]
    Store -- "expired" --> Refresh["Refresh<br/>with the provider"] --> Done
    Store -- "nothing usable" --> Browser["Browser login"] --> Done
```

The first run opens the browser. Later runs return the stored user, refreshing the tokens in the background when needed.

## Read in this order

| # | Page | You learn |
| --- | --- | --- |
| 1 | [Getting started](getting-started.md) | Add the library, register your app with the provider, run a first login |
| 2 | [SsoProvider](sso-provider.md) | Every call, the browser login settings, signing out, where the session lives |
| 3 | [Security](security.md) | What is verified for you and what is your responsibility |
| 4 | [Reference](reference.md) | Option tables, exceptions, environment variables of the examples |
| 5 | [Troubleshooting](troubleshooting.md) | Fixes for the common errors |

## The whole API you need

```cpp
SsoOptions options;
options.flow.config = discover_config(HttpClient(), "https://login.example.com", "my-client-id");
options.flow.scopes = {"openid", "profile", "email", "offline_access"};
options.service = "MyApp";

SsoProvider sso(options);
User user = sso.get_user();      // browser only when there is no usable session
```

| Call | Does |
| --- | --- |
| `get_user()` | The user: stored session, else refresh, else browser login |
| `try_get_user()` | Same, but never opens a browser. `std::nullopt` means "show your login screen" |
| `sign_in()` | Always opens the browser |
| `sign_out()` | Revokes the refresh token and forgets the session |
| `fetch_user_info()` | Current profile claims from the provider |

## Conventions

- Everything lives in namespace `ccppoauth2`. Headers are under `ccppoauth2/`.
- Failures are exceptions. [Which exception means what](reference.md#exceptions).
- Calls that talk to the network or wait for a user **block**. Run them on a worker thread in a GUI app.
- The library is a client only and verifies TLS certificates on every request. There is no switch to turn that off.
- Strings are UTF-8.

## Runnable examples

| Example | What it shows |
| --- | --- |
| `examples/sso_user` | `SsoProvider` end to end: stored session, `--userinfo`, `--logout` |
| `scripts/run_sso_user.bat` | A launcher for `sso_user`: edit the settings at the top, then run it |
| `scripts/run_xrite_uat.bat` | A complete real-world configuration (OpenID discovery, https redirect with a local certificate, private window) |

The environment variables are listed in [Reference](reference.md#environment-variables-used-by-the-examples).
