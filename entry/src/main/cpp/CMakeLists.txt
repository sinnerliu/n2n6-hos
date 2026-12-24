cmake_minimum_required(VERSION 3.5.0)
project(n2n_ohos LANGUAGES C CXX)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

# ==================== libn2n_v26.so (n2n6) ====================
set(N2N6_SOURCES
    n2n6/aes.c
    n2n6/bypass.c
    n2n6/cc20.c
    n2n6/edge.c
    n2n6/ikcp.c
    n2n6/minilzo.c
    n2n6/n2n.c
    n2n6/n2n_keyfile.c
    n2n6/pearson.c
    n2n6/sha.c
    n2n6/speck.c
    n2n6/transform_aes.c
    n2n6/transform_cc20.c
    n2n6/transform_null.c
    n2n6/transform_speck.c
    n2n6/transform_tf.c
    n2n6/twofish.c
    n2n6/upnp.c
    n2n6/version.c
    n2n6/wire.c
    n2n6/ws.c
)

add_library(n2n_v26 SHARED
    napi_init.cpp
    n2n_runner.c
    tuntap_ohos.c
    ${N2N6_SOURCES}
)

target_compile_definitions(n2n_v26 PRIVATE
    __OHOS__
    _GNU_SOURCE
    N2N_HAVE_AES
    N2N_HAVE_CC20
    N2N_VERSION=\"2.3_7.8\"
    N2N_VERSION_FULL=\"2.3_7.8\"
    N2N_OSNAME=\"HarmonyOS\"
)

target_include_directories(n2n_v26 PRIVATE
    ${NATIVERENDER_ROOT_PATH}
    ${NATIVERENDER_ROOT_PATH}/n2n6
)

set_source_files_properties(
    ${N2N6_SOURCES}
    n2n_runner.c
    tuntap_ohos.c
    PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections"
)

if(OHOS_ARCH STREQUAL "x86_64" OR CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    set_source_files_properties(
        n2n6/aes.c
        PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections -maes"
    )
endif()

target_link_libraries(n2n_v26 PUBLIC
    libace_napi.z.so
    libhilog_ndk.z.so
    pthread
)

# ==================== libn2n_v2.so (cnn2n v2.8.2) ====================
set(N2N_V2_SOURCES
    n2n_v2/src/edge.c
    n2n_v2/src/edge_utils.c
    n2n_v2/src/header_encryption.c
    n2n_v2/src/minilzo.c
    n2n_v2/src/n2n.c
    n2n_v2/src/pearson.c
    n2n_v2/src/random_numbers.c
    n2n_v2/src/speck.c
    n2n_v2/src/transform_aes.c
    n2n_v2/src/transform_cc20.c
    n2n_v2/src/transform_null.c
    n2n_v2/src/transform_speck.c
    n2n_v2/src/transform_tf.c
    n2n_v2/src/twofish.c
    n2n_v2/src/wire.c
    n2n6/aes.c
    n2n6/cc20.c
    n2n6/sha.c
)

add_library(n2n_v2 SHARED
    napi_v2_init.cpp
    n2n_v2_runner.c
    tuntap_ohos_v2.c
    ${N2N_V2_SOURCES}
)

target_compile_definitions(n2n_v2 PRIVATE
    __OHOS__
    _GNU_SOURCE
    CMAKE_BUILD
    N2N_V2_BUILD
    SKIP_MULTICAST_PEERS_DISCOVERY
    N2N_HAVE_AES
    N2N_HAVE_CC20
    GIT_RELEASE=\"2.8.2_r558_7e32ff0\"
    PACKAGE_VERSION=\"2.8.2_r558_7e32ff0\"
    PACKAGE_OSNAME=\"HarmonyOS\"
    N2N_VERSION=\"2.8.2_r558_7e32ff0\"
    N2N_OSNAME=\"HarmonyOS\"
)

target_include_directories(n2n_v2 PRIVATE
    ${NATIVERENDER_ROOT_PATH}
    ${NATIVERENDER_ROOT_PATH}/n2n_v2/include
    ${NATIVERENDER_ROOT_PATH}/n2n6
)

set_source_files_properties(
    ${N2N_V2_SOURCES}
    n2n_v2_runner.c
    tuntap_ohos_v2.c
    PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections"
)

if(OHOS_ARCH STREQUAL "x86_64" OR CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    set_source_files_properties(
        n2n6/aes.c
        PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections -maes"
    )
endif()

target_link_libraries(n2n_v2 PUBLIC
    libace_napi.z.so
    libhilog_ndk.z.so
    pthread
)
