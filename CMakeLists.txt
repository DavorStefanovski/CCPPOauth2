cmake_minimum_required(VERSION 3.21)

project(CCPPOAuth2 LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# --- Options ---
# Examples and tests default to ON only when this is the top-level project.
if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    set(CCPPOAUTH2_BUILD_DEFAULT ON)
else()
    set(CCPPOAUTH2_BUILD_DEFAULT OFF)
endif()
option(CCPPOAUTH2_BUILD_EXAMPLES "Build examples" ${CCPPOAUTH2_BUILD_DEFAULT})
option(CCPPOAUTH2_BUILD_TESTS "Build tests" ${CCPPOAUTH2_BUILD_DEFAULT})
option(CCPPOAUTH2_BUILD_CROW_EXAMPLE "Build the Crow/httplib Google example (fetches deps via FetchContent)" OFF)

# --- Dependencies (all provided by vcpkg, see vcpkg.json) ---
# Configure with: cmake --preset default   (needs VCPKG_ROOT set)
find_package(Boost REQUIRED)            # header-only use: Asio + Beast
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)

# --- Library ---
add_library(ccppoauth2
    src/http_client.cpp
    src/loopback_server.cpp
    src/pkce_flow.cpp
    src/browser.cpp
    src/system_roots.cpp
    src/oauth_internal.cpp
    src/jwt.cpp
    src/discovery.cpp
    src/endpoints.cpp
    src/device_flow.cpp
    src/process_lock.cpp
    src/sso_provider.cpp
)
add_library(CCPPOAuth2::ccppoauth2 ALIAS ccppoauth2)

# --- OS credential store backend (see include/ccppoauth2/secret_store.hpp) ---
set(CCPPOAUTH2_SECRET_BACKEND "none")
if(WIN32)
    set(CCPPOAUTH2_SECRET_BACKEND "wincred")
    target_sources(ccppoauth2 PRIVATE src/secret_store_win.cpp)
    target_link_libraries(ccppoauth2 PRIVATE advapi32)
elseif(APPLE)
    set(CCPPOAUTH2_SECRET_BACKEND "keychain")
    target_sources(ccppoauth2 PRIVATE src/secret_store_mac.cpp)
    target_link_libraries(ccppoauth2 PRIVATE "-framework CoreFoundation" "-framework Security")
else()
    option(CCPPOAUTH2_WITH_LIBSECRET "Use libsecret (GNOME Keyring / KWallet) as the OS credential store" ON)
    if(CCPPOAUTH2_WITH_LIBSECRET)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSECRET QUIET IMPORTED_TARGET libsecret-1)
        endif()
    endif()
    if(TARGET PkgConfig::LIBSECRET)
        set(CCPPOAUTH2_SECRET_BACKEND "libsecret")
        target_sources(ccppoauth2 PRIVATE src/secret_store_linux.cpp)
        target_link_libraries(ccppoauth2 PRIVATE PkgConfig::LIBSECRET)
    else()
        target_sources(ccppoauth2 PRIVATE src/secret_store_unsupported.cpp)
    endif()
endif()
message(STATUS "ccppoauth2 credential store backend: ${CCPPOAUTH2_SECRET_BACKEND}")

target_include_directories(ccppoauth2
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_features(ccppoauth2 PUBLIC cxx_std_20)
# Public headers use nlohmann::json (TokenResponse); Boost and OpenSSL stay private.
target_compile_definitions(ccppoauth2 PUBLIC CCPPOAUTH2_USE_NLOHMANN_JSON)
target_link_libraries(ccppoauth2
    PUBLIC
        nlohmann_json::nlohmann_json
    PRIVATE
        Boost::headers
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

if(WIN32)
    target_compile_definitions(ccppoauth2 PRIVATE _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(ccppoauth2 PRIVATE ws2_32 mswsock crypt32 shell32)
endif()
if(MSVC)
    target_compile_options(ccppoauth2 PRIVATE /bigobj /utf-8)
endif()

# --- Installation ---
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
set(CCPPOAUTH2_INSTALL_CMAKEDIR ${CMAKE_INSTALL_LIBDIR}/cmake/CCPPOAuth2)

install(TARGETS ccppoauth2
    EXPORT CCPPOAuth2Targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} COMPONENT Devel)

# find_package(CCPPOAuth2 CONFIG REQUIRED)  ->  target CCPPOAuth2::ccppoauth2
install(EXPORT CCPPOAuth2Targets
    NAMESPACE CCPPOAuth2::
    DESTINATION ${CCPPOAUTH2_INSTALL_CMAKEDIR}
)
configure_package_config_file(cmake/CCPPOAuth2Config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/CCPPOAuth2Config.cmake
    INSTALL_DESTINATION ${CCPPOAUTH2_INSTALL_CMAKEDIR}
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/CCPPOAuth2ConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion  # 0.x: a new minor version may break the API
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/CCPPOAuth2Config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/CCPPOAuth2ConfigVersion.cmake
    DESTINATION ${CCPPOAUTH2_INSTALL_CMAKEDIR}
)

# --- Subdirectories ---
if(CCPPOAUTH2_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(CCPPOAUTH2_BUILD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
