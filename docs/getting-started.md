# Getting started

## Requirements

- A C++20 compiler (tested with MSVC on Windows; CI is set up for GCC and Clang on Linux).
- CMake 3.21 or newer.
- [vcpkg](https://vcpkg.io) with the `VCPKG_ROOT` environment variable set. The library needs Boost (Asio and Beast), OpenSSL and nlohmann-json, all of which vcpkg installs from the repository's `vcpkg.json`.
- Linux only, optional: `libsecret-1-dev` for the OS credential store (see [SsoProvider](sso-provider.md#where-the-session-is-stored)).

## Adding the library to your project

### Option A: `add_subdirectory`

Put the repository inside your project (a git submodule works well) and link the target:

```cmake
add_subdirectory(third_party/CCPPOAuth2)
target_link_libraries(my_app PRIVATE CCPPOAuth2::ccppoauth2)
```

When it is a subproject, its examples and tests are off by default. Your own project must find Boost, OpenSSL and nlohmann-json through the same vcpkg toolchain, which the library's `CMakeLists.txt` does for you.

### Option B: install it, then `find_package`

```powershell
cmake --preset default
cmake --build build --config Release
cmake --install build --config Release --prefix C:\libs\ccppoauth2
```

```cmake
find_package(CCPPOAuth2 CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE CCPPOAuth2::ccppoauth2)
```

Configure your project with `-DCMAKE_PREFIX_PATH=C:\libs\ccppoauth2` and the same vcpkg toolchain (the package file looks for nlohmann-json, OpenSSL, Boost and Threads).

### Option C: vcpkg (overlay port)

The repository contains a vcpkg port in `ports/ccppoauth2`. Point vcpkg at it and depend on `ccppoauth2` like any other package.

Manifest mode (a `vcpkg.json` in your project):

```json
{ "dependencies": ["ccppoauth2"] }
```

```powershell
cmake -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" -DVCPKG_OVERLAY_PORTS=C:/path/to/CCPPOAuth2/ports
```

Or, for a classic install: `vcpkg install ccppoauth2 --overlay-ports=C:/path/to/CCPPOAuth2/ports`.

Your `CMakeLists.txt` is the same as for option B (`find_package(CCPPOAuth2 CONFIG REQUIRED)` and link `CCPPOAuth2::ccppoauth2`). vcpkg builds the library and its dependencies together. The port builds the checkout it lives in, so it is not yet in vcpkg's public registry.

On Windows the library is built as a static library by default, so no extra DLL is needed for the library itself. OpenSSL's DLLs come from vcpkg and must sit next to your executable. vcpkg's CMake integration copies them for you when you use its toolchain file.

## Building this repository

```powershell
cmake --preset default
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

The first configure builds Boost and OpenSSL through vcpkg, which takes a few minutes. Options:

| CMake option | Default | Meaning |
| --- | --- | --- |
| `CCPPOAUTH2_BUILD_EXAMPLES` | ON when top-level | Build `examples/` |
| `CCPPOAUTH2_BUILD_TESTS` | ON when top-level | Build the unit tests |
| `CCPPOAUTH2_WITH_LIBSECRET` | ON (Linux only) | Use libsecret for the credential store |
| `CCPPOAUTH2_BUILD_CROW_EXAMPLE` | OFF | The older Crow/httplib Google example |

## Before you write code: register your app with the provider

Every provider needs a client registration. What you need to know:

1. **Client ID** (and sometimes a secret). Desktop apps are *public clients*: they cannot keep a secret, so security comes from PKCE, which the library always uses. Some providers (Google) still hand desktop clients a "secret"; if yours does, set `options.flow.config.client_secret`.
2. **A redirect URI.** The library catches the redirect on a loopback address on your own machine:
   - Most providers accept `http://127.0.0.1` with any port (RFC 8252). Then you register nothing special and the library picks a free port.
   - Some match the redirect URI **exactly**, for example `https://localhost:9000/signin-oidc`. Then you must pin the port and path, and serve HTTPS. See [exact redirect URIs](sso-provider.md#registered-with-an-exact-redirect-uri).
3. **Scopes.** Request `openid` to get an ID token. Request `offline_access` (or whatever your provider uses) to get a refresh token. The refresh token is what makes silent sign-in on later runs possible.

## Your first login

```cpp
#include <iostream>

#include "ccppoauth2/discovery.hpp"
#include "ccppoauth2/jwt.hpp"
#include "ccppoauth2/sso_provider.hpp"

int main() {
    using namespace ccppoauth2;
    try {
        SsoOptions options;
        // Endpoints, issuer and signing keys come from <issuer>/.well-known/openid-configuration.
        // No secret given: the client is treated as a public client.
        options.flow.config = discover_config(HttpClient(), "https://login.example.com", "my-client-id");
        options.flow.scopes = {"openid", "profile", "email", "offline_access"};
        options.service = "MyApp";   // the name under which the session is stored

        SsoProvider sso(options);
        const User user = sso.get_user();   // first run: opens the browser. Later runs: no browser.

        std::cout << "signed in as " << user.name << " <" << user.email << ">"
                  << (user.id_token_verified ? "" : " (unverified)") << "\n";
        return 0;
    } catch (const OAuthError& e) {
        std::cerr << "The provider said no: " << e.what() << "\n";    // access_denied, invalid_scope, ...
    } catch (const JwtError& e) {
        std::cerr << "The ID token did not validate: " << e.what() << "\n";
    } catch (const SecretStoreError& e) {
        std::cerr << "Could not use the credential store: " << e.what() << "\n";
    } catch (const std::exception& e) {
        std::cerr << "Login failed: " << e.what() << "\n";           // timeout, network, misconfiguration
    }
    return 1;
}
```

Run it twice:

1. **First run:** your browser opens at the provider. You sign in, the browser says "Login complete", and the program prints your name. The session is now in the credential store.
2. **Second run:** it prints your name immediately, with no browser. The stored tokens were still valid, or were refreshed silently.

What happens during the first run:

1. The library starts a listener on `127.0.0.1` and learns the exact `redirect_uri`.
2. It builds the authorization URL (with the PKCE challenge, `state` and, for `openid`, a `nonce`) and opens the browser.
3. You sign in. The provider redirects the browser to the listener.
4. It checks `state` (and `iss`, when present), exchanges the code for tokens, and validates the ID token.
5. It saves the session to the credential store and returns the `User`.

If you do not want OpenID discovery, fill an `OAuthConfig` by hand or start from `config::Google()`:

```cpp
SsoOptions options;
options.flow.config = config::Google();
options.flow.config.client_id = "1234.apps.googleusercontent.com";
options.flow.config.client_secret = "the-secret-google-gave-you";   // Google desktop clients still have one
options.flow.scopes = {"openid", "email"};
```

To forget the user again, call `sso.sign_out()`, or on Windows run `scripts/forget_stored_user.bat`.

## Threading

- `get_user()`, `try_get_user()` and `sign_in()` can block for minutes when a browser login is needed (the default login timeout is 5 minutes). In a GUI app, call them from a worker thread.
- `SsoProvider` is thread-safe.
- A login needs a free port on the loopback interface for as long as it runs, so do not run two logins that pin the same port at once.

## Next steps

- Every call and setting: [SsoProvider](sso-provider.md).
- Unsure what you can trust: [Security](security.md).
- Something failed: [Troubleshooting](troubleshooting.md).
