cmake_minimum_required(VERSION 3.16)
project(HWID-Sentinel LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(HWID_WINNT "0x0502" CACHE STRING "Minimum Windows (_WIN32_WINNT), 0x0502=Server 2003 SP1")

add_library(hwid_sentinel STATIC
    src/sha256.cpp
    src/cpu_id.cpp
    src/disk_serial.cpp
    src/smbios_wmi.cpp
    src/fingerprint.cpp
    src/key_obfuscate.cpp
    src/license.cpp
    src/anti_tamper.cpp
    src/binding.cpp
)

add_library(hwid_sign_crypto STATIC tools/sign_crypto.cpp)
target_include_directories(hwid_sign_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_compile_definitions(hwid_sign_crypto PRIVATE UNICODE _UNICODE _WIN32_WINNT=${HWID_WINNT} WINVER=${HWID_WINNT})
target_link_libraries(hwid_sign_crypto PRIVATE advapi32)

target_include_directories(hwid_sentinel PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(hwid_sentinel PUBLIC
    UNICODE
    _UNICODE
    _WIN32_WINNT=${HWID_WINNT}
    WINVER=${HWID_WINNT}
    NTDDI_VERSION=0x05020200
)

target_link_libraries(hwid_sentinel PUBLIC
    advapi32
    ole32
    oleaut32
    wbemuuid
)

add_executable(license_sign tools/license_sign.cpp)
target_compile_definitions(license_sign PRIVATE
    UNICODE
    _UNICODE
    _WIN32_WINNT=${HWID_WINNT}
    WINVER=${HWID_WINNT}
)
target_link_libraries(license_sign PRIVATE hwid_sign_crypto advapi32)

add_executable(hwid_demo examples/demo_main.cpp)
target_link_libraries(hwid_demo PRIVATE hwid_sentinel)

add_executable(hwid_tests tests/test_main.cpp)
target_compile_definitions(hwid_tests PRIVATE "HWID_TEST_PRIVKEY=L\"${CMAKE_SOURCE_DIR}/tests/test_private.blob\"")
target_link_libraries(hwid_tests PRIVATE hwid_sentinel hwid_sign_crypto)

enable_testing()
add_test(NAME hwid_tests COMMAND hwid_tests)
