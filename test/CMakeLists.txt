find_package(GTest CONFIG REQUIRED)

add_executable(ccppoauth2_tests
    main.cpp
    test_utils.cpp
    test_http.cpp
    test_flow.cpp
    test_sso.cpp
    test_oidc.cpp
    test_sso_oidc.cpp
    test_transport.cpp
)

target_link_libraries(ccppoauth2_tests
    PRIVATE
        GTest::gtest
        ccppoauth2
        OpenSSL::Crypto  # test_http.cpp generates a throwaway TLS cert
        Boost::headers   # test_flow.cpp runs a tiny fake token endpoint on Beast
        Threads::Threads
)
if(WIN32)
    target_compile_definitions(ccppoauth2_tests PRIVATE _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
if(MSVC)
    target_compile_options(ccppoauth2_tests PRIVATE /bigobj /utf-8)
endif()

include(GoogleTest)
gtest_discover_tests(ccppoauth2_tests)
