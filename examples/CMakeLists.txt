add_subdirectory(loopback_login)
add_subdirectory(sso_user)

if(CCPPOAUTH2_BUILD_CROW_EXAMPLE)
    add_subdirectory(google_auth)
endif()
