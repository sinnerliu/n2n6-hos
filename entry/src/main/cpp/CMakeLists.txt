cmake_minimum_required(VERSION 3.5.0)
project(n2n_ohos LANGUAGES C CXX)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

add_definitions(
    -D__OHOS__
    -D_GNU_SOURCE
    -DN2N_NO_SOCKS5
    -DN2N_NO_UPNP
    -DN2N_HAVE_AES
    -DN2N_HAVE_CC20
    -DN2N_VERSION=\"2.3_7.1.9\"
    -DN2N_OSNAME=\"HarmonyOS\"
)

include_directories(
    ${NATIVERENDER_ROOT_PATH}
    ${NATIVERENDER_ROOT_PATH}/n2n6
)

set(N2N6_SOURCES
    n2n6/aes.c
    n2n6/cc20.c
    n2n6/edge.c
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
    n2n6/version.c
    n2n6/wire.c
)

add_library(n2n_ohos SHARED
    napi_init.cpp
    n2n_runner.c
    tuntap_ohos.c
    ${N2N6_SOURCES}
)

set_source_files_properties(
    ${N2N6_SOURCES}
    n2n_runner.c
    tuntap_ohos.c
    PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections"
)

# x86_64 目标启用 -maes 以兼容 n2n6/aes.c 中的 AES-NI 内联指令
if(OHOS_ARCH STREQUAL "x86_64" OR CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    set_source_files_properties(
        n2n6/aes.c
        PROPERTIES COMPILE_FLAGS "-O2 -std=gnu99 -fno-strict-aliasing -ffunction-sections -fdata-sections -maes"
    )
endif()

target_link_libraries(n2n_ohos PUBLIC
    libace_napi.z.so
    libhilog_ndk.z.so
    pthread
)
