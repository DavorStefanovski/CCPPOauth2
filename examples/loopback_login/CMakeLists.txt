add_executable(loopback_login main.cpp)
target_link_libraries(loopback_login PRIVATE ccppoauth2)

# X-Rite UAT (IdentityServer) login for client "Autura-Local", registered redirect https://localhost:9000/signin-oidc.
# Needs a TLS cert for the callback: .certs/localhost.pem + .certs/localhost.key (self-signed, git-ignored).
# `cmake --build --preset login-xrite-uat`
add_custom_target(run_loopback_login_xrite_uat
    COMMAND ${CMAKE_COMMAND} -E env
        "OAUTH_CLIENT_ID=Autura-Local"
        "OAUTH_AUTH_ENDPOINT=https://account-uat.xrite.com/connect/authorize"
        "OAUTH_TOKEN_ENDPOINT=https://account-uat.xrite.com/connect/token"
        "OAUTH_SCOPES=openid profile ums licenses fms fms-licenses offline_access"
        "OAUTH_PORT=9000"
        "OAUTH_CALLBACK_PATH=/signin-oidc"
        "OAUTH_REDIRECT_HOST=localhost"
        "OAUTH_TLS_CERT=${PROJECT_SOURCE_DIR}/.certs/localhost.pem"
        "OAUTH_TLS_KEY=${PROJECT_SOURCE_DIR}/.certs/localhost.key"
        "OAUTH_PRIVATE=1"
        $<TARGET_FILE:loopback_login>
    DEPENDS loopback_login
    USES_TERMINAL
    VERBATIM)
