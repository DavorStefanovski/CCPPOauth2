@echo off
rem Runs the sso_user example with your own settings.
rem
rem   run_sso_user.bat                   show the current user (opens the browser only if there is no usable session)
rem   run_sso_user.bat --userinfo        also call the provider's UserInfo endpoint
rem   run_sso_user.bat --end-session-url print the URL that ends the provider's browser session
rem   run_sso_user.bat --logout          revoke the refresh token and forget the stored session
rem
rem 1. Build first:   cmake --build build --config Debug --target sso_user
rem 2. Edit the SETTINGS below (at least OAUTH_CLIENT_ID and OAUTH_ISSUER), then run this file.
rem Variables set here exist only for this run; nothing is changed system-wide.

setlocal

rem ---------------------------------------------------------------- SETTINGS
rem Required: the client id from your provider's app registration.
set "OAUTH_CLIENT_ID=Autura-Local"

rem The provider. With an issuer, endpoints and ID token validation come from
rem <issuer>/.well-known/openid-configuration. Without one, the Google preset is used.
set "OAUTH_ISSUER=https://account-uat.xrite.com"

rem Permissions to ask for. openid = ID token, profile/email = name and email,
rem offline_access = refresh token (needed to skip the browser on later runs).
set "OAUTH_SCOPES=openid profile ums licenses fms fms-licenses offline_access"

rem Name under which the session is stored in Windows Credential Manager.
set "SSO_SERVICE=sso_user"

rem Optional. Remove "rem " in front of a line to use it.
rem set "OAUTH_CLIENT_SECRET="
rem
rem Providers that register ONE exact redirect, e.g. https://localhost:9000/signin-oidc:
set "OAUTH_PORT=9000"
set "OAUTH_CALLBACK_PATH=/signin-oidc"
set "OAUTH_REDIRECT_HOST=localhost"
set "OAUTH_TLS_CERT=%~dp0..\.certs\localhost.pem"
set "OAUTH_TLS_KEY=%~dp0..\.certs\localhost.key"
rem
rem Testing:
set "OAUTH_PRIVATE=1"
rem set "OAUTH_PROMPT=login"
rem set "OAUTH_ID_TOKEN=required"
rem
rem Explicit endpoints (override what discovery or the Google preset provides):
rem set "OAUTH_AUTH_ENDPOINT="
rem set "OAUTH_TOKEN_ENDPOINT="
rem
rem Behind a proxy:
rem set "HTTPS_PROXY=http://proxy.example:3128"
rem set "NO_PROXY=internal.example"

rem Keep the window open when the file is double-clicked. Set to 0 to disable.
if not defined PAUSE_AT_END set "PAUSE_AT_END=1"
rem ------------------------------------------------------------------------

for %%I in ("%~dp0..") do set "ROOT=%%~fI"

set "EXE="
for %%C in (Debug Release) do (
    if not defined EXE if exist "%ROOT%\build\examples\sso_user\%%C\sso_user.exe" set "EXE=%ROOT%\build\examples\sso_user\%%C\sso_user.exe"
)
if not defined EXE (
    echo sso_user.exe was not found. Build it first:
    echo     cmake --build build --config Debug --target sso_user
    set "CODE=1"
    goto :done
)

if "%OAUTH_CLIENT_ID%"=="PUT-YOUR-CLIENT-ID-HERE" (
    echo Edit %~nx0 and set OAUTH_CLIENT_ID ^(and OAUTH_ISSUER^) first.
    set "CODE=1"
    goto :done
)

"%EXE%" %*
set "CODE=%ERRORLEVEL%"

:done
if "%PAUSE_AT_END%"=="1" pause
exit /b %CODE%
