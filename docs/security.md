# Security

What the library does for you, what it leaves to you, and what to avoid.

## What is protected automatically

| Threat | Protection |
| --- | --- |
| Someone steals the authorization code from the redirect | **PKCE** (S256) on every login: the code is useless without the verifier that never left your process |
| A forged or replayed redirect | A random **`state`** is generated and compared in constant time; a mismatch aborts before any token request |
| Another server's response is accepted (mix-up attack) | When the provider sends `iss` (RFC 9207) it must equal the configured issuer. If discovery says the provider always sends it, a missing `iss` is rejected too |
| A stolen or replayed ID token | The ID token is checked: signature, issuer, audience, expiry, and a **`nonce`** that ties it to this login |
| A forged ID token signature | Only RS/PS/ES algorithms are accepted. `alg: none` and HMAC (`HS256` signed with a public key) are rejected; the key's type must match the algorithm; RSA keys under 2048 bits are refused; unknown critical header fields are refused |
| Man in the middle | TLS certificates **and host names** are verified on every request. There is no option to disable it |
| Discovery spoofing | The discovery document's `issuer` must equal the one requested |
| Other programs listening on your redirect port | The listener binds to a loopback address only (anything else is refused) and does not enable address reuse |
| Tokens lying on disk | `SsoProvider` stores them in the OS credential store, not in a file |
| Token replay by retries | POST requests (token, refresh, revoke) are never retried automatically |
| Two programs invalidating each other's refresh token | Refreshing is serialised across processes |
| Token left valid after sign-out | `sign_out()` revokes the refresh token at the provider |

## What ID token validation covers, and when it is off

Validation switches on when the `OAuthConfig` has both `issuer` and `jwks_uri`. `discover_config` and `config::Google()` provide them.

| `options.flow.id_token_validation` | Behaviour |
| --- | --- |
| `Auto` (default) | Validate when the config allows it. If it does not, the user is returned **unverified** |
| `Required` | Validate or throw. It also throws immediately, before opening a browser, if the config cannot validate |
| `Off` | Never validate |

How to tell whether you got a verified identity: `User::id_token_verified` is `true` only when verification succeeded. Verified claims are stored with the session, so a restart does not downgrade a verified user to an unverified one.

If your app makes decisions from the user's identity (who they are, what they may see), set `Required`, or check the flag and refuse unverified users. Base identity decisions on the verified `User`, not on `fetch_user_info()`, which is not signed.

## What the library does not do

- **Authorise.** A valid sign-in says who the user is. What they may do is your decision (and your API's).
- **Protect your API.** Verifying access tokens on a server is a resource server's job. This library is the client side.
- **Implement** DPoP, JWT-secured authorization requests (JAR), mTLS client authentication, encrypted ID tokens, or EdDSA signatures.

## Your responsibilities

- **Request only the scopes you need**, and `offline_access` only if you want silent sign-in.
- **Keep `client_secret` out of source control** and out of the shipped binary. A desktop app cannot keep a secret from its user, so prefer a public client without one when the provider allows it. If the provider insists on a secret for desktop clients (Google does), it is not confidential.
- **Don't log tokens.** `User` carries bearer credentials. Redact `access_token`, `refresh_token` and `id_token` in logs and crash reports.
- **Treat the stored session as sensitive.** It is protected for the signed-in OS user, not against malware running as that user.
- **Local certificates:** a self-signed certificate for an `https://localhost` redirect only protects the last hop on your own machine. Keep its key private and out of version control (this repository ignores `.certs/`).
- **Private-browser logins** (`open_private_browser`) are for testing and multi-account use. They do not make the flow more secure.

## Handling sign-out properly

For a clean sign-out do all of these that apply:

1. `end_session_url(...)` and open it, if the user should also be signed out of the provider's website. Do this first; it needs the stored ID token.
2. `sign_out()`, which revokes the refresh token and deletes the stored session.
3. Discard anything your own app cached from `User` (tokens, claims).
