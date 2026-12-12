# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.20)
project(uml_kprobe_backend_tests LANGUAGES C CXX ASM)
set(KPROBE_SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../topics/arm64-uml-kprobes"
    CACHE PATH "Reviewed topic payload or the canonical Linux replay")
option(KPROBE_SANITIZERS "Run portable state/decoder tests with ASan and UBSan" OFF)
set(PORT "${KPROBE_SOURCE_ROOT}/arch/arm64/um")
set(OS "${KPROBE_SOURCE_ROOT}/arch/um/os-Darwin")
set(SHARED "${KPROBE_SOURCE_ROOT}/arch/um/include/shared")

add_library(kprobe_core OBJECT "${PORT}/kprobes.c" "${PORT}/kprobes-decode.c")
target_include_directories(kprobe_core PRIVATE include "${PORT}" "${SHARED}")
target_compile_definitions(kprobe_core PRIVATE CONFIG_KPROBES=1 CONFIG_KRETPROBES=1)
set_target_properties(kprobe_core PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES)
add_executable(kprobe_tests test_kprobes.cpp support.cpp $<TARGET_OBJECTS:kprobe_core>)
target_include_directories(kprobe_tests PRIVATE include "${PORT}" "${SHARED}")
target_compile_features(kprobe_tests PRIVATE cxx_std_20)
foreach(target kprobe_core kprobe_tests)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
    if(KPROBE_SANITIZERS)
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    endif()
endforeach()
if(KPROBE_SANITIZERS)
    target_link_options(kprobe_tests PRIVATE -fsanitize=address,undefined)
endif()

enable_testing()
add_test(NAME uml-kprobe-state-and-decoder COMMAND kprobe_tests)
set_tests_properties(uml-kprobe-state-and-decoder PROPERTIES TIMEOUT 45)

if(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
    set(KSU_HOST_SOURCE "${OS}/ksu.c")
    if(NOT EXISTS "${KSU_HOST_SOURCE}")
        set(KSU_HOST_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/../../topics/official-kernelsu-uml/arch/um/os-Darwin/ksu.c")
    endif()
    # Signal/XOL execution uses an unsanitized copy of the very same source.
    # ASan reserves x18 and installs a separate fault/signal runtime.
    add_executable(kprobe_darwin test_darwin.cpp support.cpp
        "${PORT}/kprobes.c" "${PORT}/kprobes-decode.c"
        "${PORT}/kprobes-trampoline.S" "${OS}/kprobes.c" "${KSU_HOST_SOURCE}")
    target_include_directories(kprobe_darwin PRIVATE include "${PORT}" "${SHARED}")
    target_compile_features(kprobe_darwin PRIVATE cxx_std_20)
    target_compile_definitions(kprobe_darwin PRIVATE DARWIN_KPROBE_RUNTIME=1 CONFIG_KPROBES=1)
    target_compile_options(kprobe_darwin PRIVATE -Wall -Wextra -Werror -ffixed-x18)
    add_test(NAME uml-kprobe-darwin-real-brk COMMAND kprobe_darwin)
    set_tests_properties(uml-kprobe-darwin-real-brk PROPERTIES TIMEOUT 45)
endif()
