# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.27)
project(apple_memory_policy_tests LANGUAGES CXX)

set(KERNARIUM_SOURCE_ROOT "" CACHE PATH "Pinned Kernarium source prepared by CI")
if(NOT APPLE OR NOT EXISTS "${KERNARIUM_SOURCE_ROOT}/cmake/UmlTesting.cmake")
    message(FATAL_ERROR "Apple host and the pinned Kernarium checkout are required")
endif()

# These header-only platform tests need no emulator or third-party prefix.
# Compile their unchanged first-party sources and retain the suite registry.
set(UML_UNIT_TEST_DEFAULT_TIMEOUT 60)
set(UML_TEST_TIMEOUT_GRACE_PERIOD 5)
include("${KERNARIUM_SOURCE_ROOT}/cmake/UmlTesting.cmake")
enable_testing()
foreach(TEST_KIND IN ITEMS address_space process_entitlements)
    add_executable(${TEST_KIND}_tests
        "${KERNARIUM_SOURCE_ROOT}/tests/unit/platform/${TEST_KIND}_tests.cpp")
    target_compile_features(${TEST_KIND}_tests PRIVATE cxx_std_20)
    target_compile_options(${TEST_KIND}_tests PRIVATE -Wall -Wextra -Werror)
    target_include_directories(${TEST_KIND}_tests PRIVATE
        "${KERNARIUM_SOURCE_ROOT}/darwin/platform"
        "${KERNARIUM_SOURCE_ROOT}/tests/unit/require")
    target_link_libraries(${TEST_KIND}_tests PRIVATE "-framework CoreFoundation")
    string(REPLACE "_" "-" TEST_NAME "${TEST_KIND}")
    uml_add_unit_test(NAME "platform-${TEST_NAME}" COMMAND ${TEST_KIND}_tests)
endforeach()
