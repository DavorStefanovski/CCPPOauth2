# X-Rite UAT (client "Autura-Local") through SsoProvider: the session is kept in Windows Credential Manager,
# so the browser only opens when there is no usable stored session.
#
#   .\run_xrite_uat.ps1            show the current user (browser login only if needed)
#   .\run_xrite_uat.ps1 -Logout    forget the stored session
#
# Sets the OAUTH_* variables for this process only, then starts the sso_user example.
param([switch]$Logout)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$exe = @(
    "$root\build\examples\sso_user\Debug\sso_user.exe",
    "$root\build\examples\sso_user\Release\sso_user.exe",
    "$root\build\examples\sso_user\sso_user.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) { throw "sso_user.exe not found. Build first: cmake --build build --target sso_user" }

foreach ($f in "localhost.pem", "localhost.key") {
    if (-not (Test-Path "$root\.certs\$f")) { throw "Missing $root\.certs\$f (self-signed localhost cert)" }
}

if (-not $Logout -and (Get-NetTCPConnection -LocalPort 9000 -State Listen -ErrorAction SilentlyContinue)) {
    throw "Port 9000 is already in use. Stop the other loopback_login / sso_user first."
}

$env:OAUTH_CLIENT_ID        = "Autura-Local"
# Discovery fills in the endpoints and turns on ID token validation (signature, issuer, audience, nonce).
$env:OAUTH_ISSUER           = "https://account-uat.xrite.com"
$env:OAUTH_SCOPES           = "openid profile ums licenses fms fms-licenses offline_access"
$env:OAUTH_PORT             = "9000"
$env:OAUTH_CALLBACK_PATH    = "/signin-oidc"
$env:OAUTH_REDIRECT_HOST    = "localhost"
$env:OAUTH_TLS_CERT         = "$root\.certs\localhost.pem"
$env:OAUTH_TLS_KEY          = "$root\.certs\localhost.key"
$env:OAUTH_PRIVATE          = "1"
$env:SSO_SERVICE            = "ccppoauth2-xrite-uat"

if ($Logout) { & $exe --logout } else { & $exe }
exit $LASTEXITCODE
