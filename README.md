# CCPPOAuth2

A C++20 OAuth 2.0 / OpenID Connect **client** library for desktop apps. `SsoProvider` signs the user in through their browser (authorization code + PKCE, RFC 7636 and RFC 8252), validates the ID token, and keeps the session in the operating system's credential store. The next run is signed in without opening a browser.

**Documentation:** start with [docs/getting-started.md](docs/getting-started.md). The [docs index](docs/README.md) links the `SsoProvider` guide, security notes, reference tables and troubleshooting.

HTTP and TLS use [Boost.Beast](https://www.boost.org/doc/libs/release/libs/beast/) (with OpenSSL). Dependencies are managed with [vcpkg](https://vcpkg.io) in manifest mode.

Originally based on MiniOAuth2 by [Mhr1375](https://github.com/Mhr1375) (MIT License).

## Usage

```cpp
#include "ccppoauth2/discovery.hpp"
#include "ccppoauth2/sso_provider.hpp"

using namespace ccppoauth2;

SsoOptions options;
// Endpoints, issuer and signing keys come from <issuer>/.well-known/openid-configuration.
// A client secret is optional: without one the client is treated as public.
options.flow.config = discover_config(HttpClient(), "https://login.example.com", "my-client-id");
// Scopes are the permissions you ask the user to grant:
//   openid => ID token (who the user is), profile/email => name and email claims,
//   offline_access => refresh token, which makes later runs sign in without a browser.
options.flow.scopes = {"openid", "profile", "email", "offline_access"};
// The name your saved login is filed under in the OS credential store (<service>/<account>).
// Use your app's name; apps with the same service share one session.
options.service = "MyApp";

SsoProvider sso(options);
User user = sso.get_user();         // stored session, else silent refresh, else browser login
// Send the token to your own API with your own HTTP code (the library does not make those calls):
//   Authorization: Bearer <user.access_token>
// Call get_user() again before each request; it refreshes the token when needed.
sso.sign_out();                     // revokes the refresh token at the provider, forgets the session
```

- `try_get_user()` never opens a browser and returns `std::nullopt` when the user must sign in. Use it at startup of a GUI app.
- `User::id_token_verified` says whether the claims were validated.
- Without a refresh token the session lasts only until the access token expires.
- The redirect URI is `http://127.0.0.1:<port>/callback`, with the port chosen at runtime, unless you set `options.flow.port`. Your provider must accept loopback redirects (Google "Desktop app" clients do). No TLS is needed for that: the redirect never leaves your machine.
- TLS options are only for providers where your client is registered with one exact HTTPS redirect, such as `https://localhost:9000/signin-oidc`. Then you also set the port, path, host and a certificate:

  ```cpp
  options.flow.port = 9000;
  options.flow.callback_path = "/signin-oidc";
  options.flow.redirect_host = "localhost";
  options.flow.tls_cert_file = "localhost.pem";   // PEM certificate
  options.flow.tls_key_file  = "localhost.key";   // PEM private key
  ```

  Details and how to make a local certificate: [exact redirect URIs](docs/sso-provider.md#registered-with-an-exact-redirect-uri). Requests to the provider always verify TLS certificates; that cannot be turned off.

Where the session is kept:

| Platform | Backend | Notes |
|---|---|---|
| Windows | Credential Manager | Tested. Values larger than one credential are split over several. |
| macOS | Keychain (Security.framework) | Not yet compiled or tested. |
| Linux | Secret Service via libsecret | Needs `libsecret-1-dev` at build time and a running keyring (GNOME Keyring, KWallet) at runtime. Not yet compiled or tested. |

## Dependencies

All come from `vcpkg.json`: `boost-asio`, `boost-beast`, `openssl`, `nlohmann-json`, and `gtest` (the `tests` feature, on by default).

## Building

Prerequisites: a C++20 compiler, CMake 3.21+, and vcpkg with `VCPKG_ROOT` set.

```powershell
cmake --preset default
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

The first configure builds Boost and OpenSSL through vcpkg, which takes a few minutes. Without presets, pass `-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake`.

Options: `CCPPOAUTH2_BUILD_EXAMPLES`, `CCPPOAUTH2_BUILD_TESTS` (both ON for a top-level build, OFF as a subproject), `CCPPOAUTH2_BUILD_CROW_EXAMPLE` (the older Crow/httplib example, OFF by default).

To consume it from another CMake project, either `add_subdirectory` it, or `cmake --install` it and use `find_package(CCPPOAuth2 CONFIG REQUIRED)`. Both give you the target `CCPPOAuth2::ccppoauth2`. Linux builds look for libsecret through pkg-config (`-DCCPPOAUTH2_WITH_LIBSECRET=OFF` to skip it).

## Running the example

`examples/sso_user` signs in through `SsoProvider` against Google by default.

1. In the Google Cloud Console create an OAuth client of type **Desktop app**.
2. Set `OAUTH_CLIENT_ID` (and `OAUTH_CLIENT_SECRET`, which Google still issues for desktop clients).
3. Run it:

```powershell
$env:OAUTH_CLIENT_ID = "YOUR_ID.apps.googleusercontent.com"
$env:OAUTH_CLIENT_SECRET = "YOUR_SECRET"
.\build\examples\sso_user\Debug\sso_user.exe
```

Run it a second time: it prints the same user without opening the browser. `--userinfo` calls the UserInfo endpoint and `--logout` signs out.

Other providers: set `OAUTH_ISSUER` (discovery, also turns on ID token validation), or `OAUTH_AUTH_ENDPOINT`, `OAUTH_TOKEN_ENDPOINT` and `OAUTH_SCOPES`.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

It includes PicoSHA2, which is also distributed under the MIT License.
