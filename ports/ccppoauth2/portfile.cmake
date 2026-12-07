# Overlay port that builds the library from the checkout it lives in (ports/ccppoauth2 -> repository root).
# Use it with:  vcpkg install ccppoauth2 --overlay-ports=<repo>/ports
# or, in manifest mode:  -DVCPKG_OVERLAY_PORTS=<repo>/ports
#
# To publish through a registry instead, replace SOURCE_PATH with vcpkg_from_github(...) for a tagged release.

# The library is a static library; on dynamic-linkage triplets vcpkg builds this port statically.
vcpkg_check_linkage(ONLY_STATIC_LIBRARY)

get_filename_component(SOURCE_PATH "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DCCPPOAUTH2_BUILD_EXAMPLES=OFF
        -DCCPPOAUTH2_BUILD_TESTS=OFF
)
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME CCPPOAuth2 CONFIG_PATH lib/cmake/CCPPOAuth2)

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")

file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
