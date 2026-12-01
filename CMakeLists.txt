# jcl-devrpc: device management RPC (BLE GATT + signed MQTT), adoption and auth.
# ESP-IDF: device side. Desktop: host side (see below).
cmake_minimum_required(VERSION 3.16)
if(ESP_PLATFORM)
    idf_component_register(SRCS "src/jcl_rpc.c"
                           INCLUDE_DIRS "include"
                           REQUIRES jcl-json jcl-esp-base bt mbedtls esp_timer esp_system)
    return()
endif()

# ---- host side ----
project(jcl_devrpc C)
if(NOT TARGET cjson)
    include(FetchContent)
    FetchContent_Declare(cjson
        URL https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.19.tar.gz
        SOURCE_SUBDIR _no_cmake_)
    FetchContent_MakeAvailable(cjson)
    add_library(cjson STATIC ${cjson_SOURCE_DIR}/cJSON.c)
    target_include_directories(cjson PUBLIC ${cjson_SOURCE_DIR})
endif()

add_library(jcl_devrpc_host STATIC src/jcl_rpc_host.c src/jcl_sha256.c)
target_include_directories(jcl_devrpc_host PUBLIC include)
target_link_libraries(jcl_devrpc_host PUBLIC cjson)
