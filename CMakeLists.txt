# /*
#  * Copyright (c) 2026
#  *
#  * Hochschule Offenburg, University of Applied Sciences
#  * Institute for reliable Embedded Systems
#  * and Communications Electronic (ivESK)
#  *
#  * This file is licensed as described in the "LICENSE" file
#  * included within the root folder of this work.
#  */

cmake_minimum_required(VERSION 3.19)

# Compatibility shim for mbedTLS 2.28 submodule
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

project(spsec_participant VERSION 1.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Default build type: RelWithDebInfo
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "Build type" FORCE)
endif()

# Platform selection: linux (default) or lpc55s16
set(SPSEC_PLATFORM "linux" CACHE STRING "Target platform (linux|lpc55s16)")
set_property(CACHE SPSEC_PLATFORM PROPERTY STRINGS "linux" "lpc55s16")

string(TOLOWER "${SPSEC_PLATFORM}" spsec_platform_lower)

if(NOT (spsec_platform_lower STREQUAL "linux" OR spsec_platform_lower STREQUAL "lpc55s16"))
    message(FATAL_ERROR "Unsupported SPSEC_PLATFORM: ${SPSEC_PLATFORM} (use linux or lpc55s16)")
endif()

message(STATUS "Target platform: ${spsec_platform_lower}")

# Platform-specific configuration
if(spsec_platform_lower STREQUAL "lpc55s16")
    # Bare metal: no pthreads, no stdio filesystem, no POSIX
    set(PLATFORM_BAREMETAL 1)
    set(SPSEC_DEFINES
        SDK_OS_BAREMETAL
        LPC55_SERIES
        SPSEC_PLATFORM_LPC55S16
    )
    # Toolchain file should set CMAKE_C_COMPILER, CMAKE_SYSTEM_NAME=Generic, etc.
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        message(WARNING "LPC55S16 build expects GCC or Clang cross-compiler")
    endif()
    # No pthread for baremetal
    set(PLATFORM_LIBS "")
    # Linker script, startup code, etc. provided by SDK
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} --specs=nano.specs --specs=nosys.specs")
else()
    # Linux: POSIX, pthreads, filesystem
    set(PLATFORM_BAREMETAL 0)
    set(SPSEC_DEFINES "")
    set(PLATFORM_LIBS pthread)
endif()

# Base compiler flags
set(COMMON_C_FLAGS "-Wall -Wextra -Wpedantic -g")
if(spsec_platform_lower STREQUAL "linux")
    set(COMMON_C_FLAGS "${COMMON_C_FLAGS} -O0 -pthread")
else()
    set(COMMON_C_FLAGS "${COMMON_C_FLAGS} -O2 -ffunction-sections -fdata-sections")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections")
endif()

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${COMMON_C_FLAGS}")

# Additional warning flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wformat=2 -Wformat-security")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wstrict-overflow=2")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wnull-dereference")
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    # -Warray-bounds=2 is GCC-only; Clang rejects the leveled form
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Warray-bounds=2")
endif()

# Hardening (Linux only - PIE/RELRO are ELF-loader concepts that don't
# apply to the bare-metal lpc55s16 static image).
if(spsec_platform_lower STREQUAL "linux")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_FORTIFY_SOURCE=2 -fstack-protector-strong")
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie -Wl,-z,relro,-z,now")
endif()

# Enable -Werror for CI builds
option(WERROR "Treat warnings as errors" OFF)
option(SPSEC_LOG_SECRETS "Enable logging of secret material (keys, salts, plaintext) - DEBUG ONLY" OFF)
if(WERROR)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Werror")
    message(STATUS "Warnings as errors: ENABLED")
else()
    message(STATUS "Warnings as errors: DISABLED (use -DWERROR=ON to enable)")
endif()
if(SPSEC_LOG_SECRETS)
    add_compile_definitions(SPSEC_LOG_SECRETS=1)
    message(STATUS "Secret logging: ENABLED (DEBUG BUILD ONLY!)")
else()
    message(STATUS "Secret logging: DISABLED (production safe)")
endif()
# Log tags (common/docs/LOG_TAGS.md): message id and arguments instead of the text, decoded on
# the PC by common/tools/log_decode.py. OFF (default): full-text logs as before.
option(SPSEC_LOG_TAGS "Log messages as tags, decoded by common/tools/log_decode.py" OFF)
if(SPSEC_LOG_TAGS)
    add_compile_definitions(SPSEC_LOG_TAGS=1)
endif()

# libFuzzer targets (clang): -DCMAKE_C_COMPILER=clang -DSPSEC_FUZZ=ON
option(SPSEC_FUZZ "Build libFuzzer targets (needs clang)" OFF)
if(SPSEC_FUZZ)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
endif()

# Sanitizer support (Linux only)
if(spsec_platform_lower STREQUAL "linux")
    set(SANITIZE "" CACHE STRING "Enable sanitizers (address|undefined|memory|thread)")
    if(SANITIZE)
        if(SANITIZE STREQUAL "address")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -fno-omit-frame-pointer")
            set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address")
            message(STATUS "AddressSanitizer: ENABLED")
        elseif(SANITIZE STREQUAL "undefined")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=undefined -fno-omit-frame-pointer")
            set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=undefined -lstdc++")
            message(STATUS "UndefinedBehaviorSanitizer: ENABLED")
        elseif(SANITIZE STREQUAL "address,undefined" OR SANITIZE STREQUAL "undefined,address")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer")
            set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined -lstdc++")
            message(STATUS "AddressSanitizer + UndefinedBehaviorSanitizer: ENABLED")
        elseif(SANITIZE STREQUAL "memory")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=memory -fno-omit-frame-pointer")
            set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=memory")
            message(STATUS "MemorySanitizer: ENABLED")
        elseif(SANITIZE STREQUAL "thread")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=thread")
            set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=thread")
            message(STATUS "ThreadSanitizer: ENABLED")
        else()
            message(FATAL_ERROR "Unknown SANITIZE value '${SANITIZE}' (use address|undefined|address,undefined|memory|thread)")
        endif()
    endif()

    # Code coverage (Linux only)
    option(SPSEC_COVERAGE "Enable gcov/lcov coverage instrumentation" OFF)
    if(SPSEC_COVERAGE)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} --coverage -O0 -g")
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} --coverage")
        message(STATUS "Coverage instrumentation: ENABLED (gcov/lcov)")
    endif()
endif()

# Generate compile_commands.json for clang-tidy and other tools
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Salt length is fixed at 16 bytes (128 bit) by SPsec302 v1.44 §2.5 (common/include/keys.h).
if(DEFINED SPSEC_SALT_LEN)
    message(WARNING "SPSEC_SALT_LEN is obsolete: the salt is fixed at 16 bytes")
    unset(SPSEC_SALT_LEN CACHE)
endif()

# Crypto backend selection
set(SPSEC_CRYPTO_BACKEND "wolfssl" CACHE STRING "Crypto backend to use (mbedtls|wolfssl)")
set_property(CACHE SPSEC_CRYPTO_BACKEND PROPERTY STRINGS "mbedtls" "wolfssl")

string(TOLOWER "${SPSEC_CRYPTO_BACKEND}" spsec_crypto_backend_lower)

set(SPSEC_BACKEND_SOURCES "")
set(SPSEC_BACKEND_LIBS "")
set(SPSEC_BACKEND_DEFINES "")

# Configure mbedTLS build options before add_subdirectory
set(ENABLE_TESTING OFF CACHE BOOL "Enable testing" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "Enable programs" FORCE)
set(BUILD_MBEDTLS_LIBRARY OFF CACHE BOOL "Build TLS library" FORCE)
set(BUILD_MBEDX509_LIBRARY OFF CACHE BOOL "Build X.509 library" FORCE)
set(BUILD_MBEDCRYPTO_LIBRARY ON CACHE BOOL "Build crypto library" FORCE)

# Ensure submodule exists before building
function(spsec_require_submodule _dir)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_dir}/CMakeLists.txt")
        message(FATAL_ERROR
            "Submodule '${_dir}' is missing or empty.\n"
            "This repository vendors its crypto backend as a git submodule. Initialise just that one (not --recursive:\n"
            "the nested submodules are not needed):\n"
            "    git submodule update --init ${_dir}\n"
            "and re-run cmake. (Selected backend: ${SPSEC_CRYPTO_BACKEND}; -DSPSEC_CRYPTO_BACKEND=mbedtls needs only external/mbedtls)")
    endif()
endfunction()

if(spsec_crypto_backend_lower STREQUAL "mbedtls")
    set(SPSEC_ENABLE_MBEDTLS ON)
    spsec_require_submodule(external/mbedtls)
    add_subdirectory(external/mbedtls EXCLUDE_FROM_ALL)
    # Disable strict conversion warnings and -Werror for external mbedTLS library
    if(TARGET mbedcrypto)
        target_compile_options(mbedcrypto PRIVATE -Wno-sign-conversion -Wno-conversion -Wno-strict-overflow -Wno-error=null-dereference)
        set_target_properties(mbedcrypto PROPERTIES COMPILE_FLAGS "-Wno-error")
    endif()
    set(SPSEC_BACKEND_SOURCES
        common/crypto_backend_mbedtls.c
        common/crypto_rng_mbedtls.c
        common/crypto_kdf_mbedtls.c
        common/crypto_kdf_registry.c)
    set(SPSEC_BACKEND_LIBS mbedcrypto)
    set(SPSEC_BACKEND_DEFINES SPSEC_ENABLE_MBEDTLS)

elseif(spsec_crypto_backend_lower STREQUAL "wolfssl")
    set(SPSEC_ENABLE_WOLFSSL ON)
    set(WOLFSSL_EXAMPLES "no" CACHE STRING "Enable examples (default: enabled)" FORCE)
    set(WOLFSSL_CRYPT_TESTS "no" CACHE STRING "Enable Crypt Bench/Test (default: enabled)" FORCE)
    set(WOLFSSL_CRYPT_TESTS_LIBS "no" CACHE STRING "Build static libraries from the wolfCrypt test and benchmark sources (default: disabled)" FORCE)
    if(PLATFORM_BAREMETAL)
        # No pthreads on bare metal - keep wolfSSL out of HAVE_PTHREAD/THREAD_TYPE.
        set(WOLFSSL_SINGLE_THREADED "yes" CACHE STRING "Enable wolfSSL single threaded" FORCE)
    endif()
    spsec_require_submodule(external/wolfssl)
    add_subdirectory(external/wolfssl EXCLUDE_FROM_ALL)
    if(TARGET wolfssl)
        target_compile_definitions(wolfssl PUBLIC WOLFSSL_USER_SETTINGS)
        target_include_directories(wolfssl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/common/include)
        if(PLATFORM_BAREMETAL)
            # Disable POSIX filesystem and directory access on bare metal.
            target_compile_definitions(wolfssl PUBLIC NO_FILESYSTEM NO_WOLFSSL_DIR)
        endif()
        # wolfSSL ASCON source path
        set(_spsec_ascon_src
            ${CMAKE_CURRENT_SOURCE_DIR}/external/wolfssl/wolfcrypt/src/ascon.c)
        if(NOT EXISTS "${_spsec_ascon_src}")
            message(FATAL_ERROR "wolfSSL Ascon source not found at ${_spsec_ascon_src}")
        endif()
        target_sources(wolfssl PRIVATE ${_spsec_ascon_src})
        # Compiler warning suppressions for external wolfssl
        target_compile_options(wolfssl PRIVATE -Wno-strict-overflow -Wno-pedantic)
    endif()
    set(SPSEC_BACKEND_SOURCES
            common/crypto_backend_wolfssl.c
            common/crypto_rng_wolfssl.c
            common/crypto_kdf_wolfssl.c
            common/crypto_kdf_registry.c)
    set(SPSEC_BACKEND_LIBS wolfssl::wolfssl)
    set(SPSEC_BACKEND_DEFINES
        SPSEC_ENABLE_WOLFSSL
        WOLFSSL_EXPERIMENTAL_SETTINGS
        HAVE_ASCON
        WOLFSSL_ASCON
        WOLFSSL_MIN_AUTH_TAG_SZ=8)

else()
    message(FATAL_ERROR "Unsupported SPSEC_CRYPTO_BACKEND value: ${SPSEC_CRYPTO_BACKEND}")
endif()

message(STATUS "Configuring crypto backend: ${spsec_crypto_backend_lower}")

# Include directories
if(SPSEC_ENABLE_MBEDTLS)
    include_directories(${CMAKE_SOURCE_DIR}/external/mbedtls/include)
endif()
if(SPSEC_ENABLE_WOLFSSL)
    include_directories(${CMAKE_SOURCE_DIR}/external/wolfssl)
endif()
# Sources and include directories come from each subrepository's
# sources.cmake, so every target (Linux, LPC55S16) builds the same lists.
set(SPSEC_CAN_PORT linux)
set(SPSEC_COMMON_DIR ${CMAKE_SOURCE_DIR}/common)
set(SPSEC_PLATFORM_DIR ${CMAKE_SOURCE_DIR}/platform)
set(SPSEC_PARTICIPANT_DIR ${CMAKE_SOURCE_DIR}/spsec_participant)
set(SPSEC_CAN_PROTOCOL_DIR ${CMAKE_SOURCE_DIR}/spsec_can_protocol)
include(${SPSEC_COMMON_DIR}/sources.cmake)
include(${SPSEC_PLATFORM_DIR}/sources.cmake)
include(${SPSEC_PARTICIPANT_DIR}/sources.cmake)
include(${SPSEC_CAN_PROTOCOL_DIR}/sources.cmake)
include_directories(
    ${SPSEC_COMMON_INCLUDE_DIRS}
    ${SPSEC_PLATFORM_INCLUDE_DIRS}
    ${SPSEC_PARTICIPANT_INCLUDE_DIRS}
    ${SPSEC_CAN_PROTOCOL_INCLUDE_DIRS})
set(COMMON_SOURCES ${SPSEC_COMMON_SOURCES})
set(PLATFORM_SOURCES ${SPSEC_PLATFORM_SOURCES})
set(PARTICIPANT_SOURCES ${SPSEC_PARTICIPANT_SOURCES})
set(PROJECT_SOURCES ${SPSEC_CAN_PROTOCOL_SOURCES})

# Core static library (shared by the binary and the unit tests)
add_library(spsec_core STATIC
    ${COMMON_SOURCES}
    ${SPSEC_BACKEND_SOURCES}
    ${PLATFORM_SOURCES}
    ${PARTICIPANT_SOURCES}
    ${PROJECT_SOURCES}
)
target_link_libraries(spsec_core PUBLIC ${SPSEC_BACKEND_LIBS} ${PLATFORM_LIBS})

# ─────────────────────────────────────────────────────────────────────────────
# FLM behind the code update registers (D2h staged as SUIT, D3h status)
# ─────────────────────────────────────────────────────────────────────────────
option(SPSEC_WITH_FLM "Stage D2h code updates with FLM-Update / FLM-Boot (SUIT envelopes)" OFF)
option(SPSEC_FLM_RECEIPTS "FLM install receipts through D4h/D5h (FLM ADR 0037, 0043)" ON)
# SPSEC_FLM_LAYOUT: the FLM memory layout the Linux participant starts with (runtime override: environment SPSEC_FLM_LAYOUT).
#   host      flm-core's test layout (port/host/host_layout.h): 256 KiB NOR file, 4 KiB sectors, two components, copy mode
#   lpc55s16  the LPC55S16 board's layout (platform/flm_layout_lpc55s16.h): swap mode, 512-byte pages, images up to 99,328 bytes
set(SPSEC_FLM_LAYOUT "host" CACHE STRING "FLM memory layout of the Linux participant: host | lpc55s16")
set_property(CACHE SPSEC_FLM_LAYOUT PROPERTY STRINGS host lpc55s16)
if(NOT SPSEC_FLM_LAYOUT STREQUAL "host" AND NOT SPSEC_FLM_LAYOUT STREQUAL "lpc55s16")
    message(FATAL_ERROR "SPSEC_FLM_LAYOUT must be host or lpc55s16, not '${SPSEC_FLM_LAYOUT}'")
endif()
option(SPSEC_FLM_RECEIPT_KEY "Device receipt key K_dr (SPSEC_FLM_RECEIPT_KEY_FILE): receipts for HSS-LMS devices (FLM ADR 0044)" ON)
# FLM_CODE_DIR: the flm-core tree; default the pinned git submodule external/flm-core (flm-core)
set(_FLM_CORE_SUBMODULE "${CMAKE_CURRENT_SOURCE_DIR}/external/flm-core")
if(EXISTS "${_FLM_CORE_SUBMODULE}/include/flm/flm_envelope.h")
    set(FLM_CODE_DIR "${_FLM_CORE_SUBMODULE}" CACHE PATH "FLM source tree (flm-core; default external/flm-core)")
else()
    set(FLM_CODE_DIR "" CACHE PATH "FLM source tree (flm-core; default external/flm-core)")
endif()
if(SPSEC_WITH_FLM)
    # external/flm-core is not public yet. .gitmodules marks it update = none, so clones skip it;
    # with access to its repository the first configure with FLM fetches it.
    if(FLM_CODE_DIR STREQUAL "" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
        message(STATUS "FLM: fetching the submodule external/flm-core (needs access to its repository)")
        execute_process(COMMAND git submodule update --init --checkout external/flm-core
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" RESULT_VARIABLE _flm_fetch)
        if(_flm_fetch EQUAL 0 AND EXISTS "${_FLM_CORE_SUBMODULE}/include/flm/flm_envelope.h")
            set(FLM_CODE_DIR "${_FLM_CORE_SUBMODULE}" CACHE PATH "FLM source tree (flm-core; default external/flm-core)" FORCE)
        endif()
    endif()
    if(NOT EXISTS "${FLM_CODE_DIR}/include/flm/flm_envelope.h")
        message(FATAL_ERROR "SPSEC_WITH_FLM needs flm-core, which is not public yet: "
            "git submodule update --init --checkout external/flm-core, or -DFLM_CODE_DIR=<flm-core tree>")
    endif()
    # Compiled here rather than via add_subdirectory, so FLM's own tests stay
    # out of this project's ctest run.
    add_library(spsec_flm STATIC
        ${FLM_CODE_DIR}/src/flm_state.c
        ${FLM_CODE_DIR}/src/flm_update.c
        ${FLM_CODE_DIR}/src/flm_boot.c
        ${FLM_CODE_DIR}/src/flm_envelope.c
        ${FLM_CODE_DIR}/crypto/flm_sha256.c
        ${FLM_CODE_DIR}/crypto/flm_lms.c
        ${FLM_CODE_DIR}/crypto/flm_aes.c
        ${FLM_CODE_DIR}/verify/flm_cbor.c
        ${FLM_CODE_DIR}/verify/verify_suit.c
        ${FLM_CODE_DIR}/port/host/hal_file_flash.c
        ${FLM_CODE_DIR}/port/paged/flm_page_flash.c
    )
    target_include_directories(spsec_flm PUBLIC
        ${FLM_CODE_DIR}/include ${FLM_CODE_DIR}/crypto ${FLM_CODE_DIR}/verify ${FLM_CODE_DIR}/port/host ${FLM_CODE_DIR}/port/paged
        PRIVATE ${FLM_CODE_DIR}/src)
    set_target_properties(spsec_flm PROPERTIES C_STANDARD 99)
    target_sources(spsec_core PRIVATE spsec_participant/participant_flm.c ${SPSEC_PLATFORM_FLM_SOURCES})
    target_compile_definitions(spsec_core PUBLIC SPSEC_WITH_FLM=1)
    target_compile_definitions(spsec_core PRIVATE SPSEC_FLM_LAYOUT_DEFAULT="${SPSEC_FLM_LAYOUT}")
    if(SPSEC_FLM_RECEIPTS)
        target_compile_definitions(spsec_core PUBLIC SPSEC_FLM_RECEIPTS=1)
        if(SPSEC_FLM_RECEIPT_KEY)
            target_compile_definitions(spsec_core PUBLIC SPSEC_FLM_RECEIPT_KEY=1)
        endif()
    endif()
    target_link_libraries(spsec_core PUBLIC spsec_flm)
    message(STATUS "FLM: D2h staged through FLM-Update, sources ${FLM_CODE_DIR}")
endif()
if(SPSEC_BACKEND_DEFINES)
    target_compile_definitions(spsec_core PUBLIC ${SPSEC_BACKEND_DEFINES})
endif()
if(SPSEC_DEFINES)
    target_compile_definitions(spsec_core PUBLIC ${SPSEC_DEFINES})
endif()
# Apply stricter warnings only to project code, not external libraries
target_compile_options(spsec_core PRIVATE -Wsign-conversion -Wconversion)

# Executable target(s)
if(spsec_platform_lower STREQUAL "linux")
    add_executable(spsec_participant src/main_participant.c)
    target_link_libraries(spsec_participant spsec_core)
    target_compile_options(spsec_participant PRIVATE -Wsign-conversion -Wconversion)
    set(EXECUTABLE_OUTPUT_NAME "spsec_participant")
elseif(spsec_platform_lower STREQUAL "lpc55s16")
    message(STATUS "LPC55S16: Library-only build. Provide your own main.c linking spsec_core.")
    set(EXECUTABLE_OUTPUT_NAME "spsec_lpc55s16")
endif()

# Tests (Linux only)
option(SPSEC_BUILD_TESTS "Build the SPsec unit/e2e test suite" ON)
if(spsec_platform_lower STREQUAL "linux" AND SPSEC_BUILD_TESTS)
    enable_testing()
    if(SPSEC_FUZZ)
        # Every CAN frame on the bus is untrusted input: the frame parsers.
        add_executable(fuzz_can_frame tests/fuzz/fuzz_can_frame.c)
        target_link_libraries(fuzz_can_frame spsec_core)
        target_link_options(fuzz_can_frame PRIVATE -fsanitize=fuzzer)
        # The same frames through a participant's SECURE loop (its own free paths).
        add_executable(fuzz_secure_loop tests/fuzz/fuzz_secure_loop.c)
        target_link_libraries(fuzz_secure_loop spsec_core)
        target_link_options(fuzz_secure_loop PRIVATE -fsanitize=fuzzer -Wl,--wrap=participant_channel_receive)
        if(SPSEC_WITH_FLM AND SPSEC_FLM_RECEIPTS)
            # The install receipt registers D4h/D5h (FLM ADR 0037, 0043) in any order, session and length.
            add_executable(fuzz_flm_receipt tests/fuzz/fuzz_flm_receipt.c)
            target_link_libraries(fuzz_flm_receipt spsec_core)
            target_link_options(fuzz_flm_receipt PRIVATE -fsanitize=fuzzer)
        endif()
    endif()
    add_executable(test_crypto tests/test_crypto.c)
    target_link_libraries(test_crypto spsec_core)
    add_test(NAME crypto_kat COMMAND test_crypto)

    add_executable(test_auth_only tests/test_auth_only.c)
    target_link_libraries(test_auth_only spsec_core)
    add_test(NAME auth_only COMMAND test_auth_only)

    add_executable(test_nonce tests/test_nonce.c)
    target_link_libraries(test_nonce spsec_core)
    add_test(NAME nonce_construction COMMAND test_nonce)

    add_executable(test_timer tests/test_timer.c)
    target_link_libraries(test_timer spsec_core)
    add_test(NAME timer_guard COMMAND test_timer)
    add_executable(test_log_json_escape tests/test_log_json_escape.c)
    target_link_libraries(test_log_json_escape spsec_core)
    add_test(NAME log_json_escape COMMAND test_log_json_escape)

    add_executable(test_participant_state tests/test_participant_state.c)
    target_link_libraries(test_participant_state spsec_core)
    add_test(NAME participant_state_transitions COMMAND test_participant_state)

    add_executable(test_register_dispatch tests/test_register_dispatch.c)
    target_link_libraries(test_register_dispatch spsec_core)
    add_test(NAME register_dispatch COMMAND test_register_dispatch)

    add_executable(test_protocol_parsers tests/test_protocol_parsers.c)
    target_link_libraries(test_protocol_parsers spsec_core)
    add_test(NAME protocol_parsers COMMAND test_protocol_parsers)

    add_executable(test_config tests/test_config.c)
    target_link_libraries(test_config spsec_core)
    add_test(NAME config_validation COMMAND test_config)

    add_executable(test_keys tests/test_keys.c)
    target_link_libraries(test_keys spsec_core)
    add_test(NAME keys_lifecycle COMMAND test_keys)

    add_executable(test_register_validation tests/test_register_validation.c)
    target_link_libraries(test_register_validation spsec_core)
    add_test(NAME register_validation COMMAND test_register_validation)

    add_executable(test_messages tests/test_messages.c)
    target_link_libraries(test_messages spsec_core)
    add_test(NAME messages_lifecycle COMMAND test_messages)

    add_executable(test_session_timeout tests/test_session_timeout.c)
    target_link_libraries(test_session_timeout spsec_core)
    add_test(NAME session_timeout COMMAND test_session_timeout)

    add_executable(test_register_write_apply tests/test_register_write_apply.c)
    target_link_libraries(test_register_write_apply spsec_core)
    add_test(NAME register_write_apply COMMAND test_register_write_apply)

    add_executable(test_register_write_status tests/test_register_write_status.c)
    target_link_libraries(test_register_write_status spsec_core)
    add_test(NAME register_write_status COMMAND test_register_write_status)

    add_executable(test_register_write_code_update tests/test_register_write_code_update.c)
    target_link_libraries(test_register_write_code_update spsec_core)
    add_test(NAME register_write_code_update COMMAND test_register_write_code_update)

    if(SPSEC_WITH_FLM)
        add_executable(test_participant_flm tests/test_participant_flm.c
            tests/support/suit_test_builder.c tests/support/lms_test_signer.c)
        target_include_directories(test_participant_flm PRIVATE tests/support)
        target_link_libraries(test_participant_flm spsec_core)
        add_test(NAME participant_flm COMMAND test_participant_flm)

        # the layout "lpc55s16": the board's firmware images (swap mode, 512-byte pages) through the participant's FLM port
        add_executable(test_flm_layout_lpc55s16 tests/test_flm_layout_lpc55s16.c
            tests/support/suit_test_builder.c tests/support/lms_test_signer.c)
        target_include_directories(test_flm_layout_lpc55s16 PRIVATE tests/support)
        target_link_libraries(test_flm_layout_lpc55s16 spsec_core)
        add_test(NAME flm_layout_lpc55s16 COMMAND test_flm_layout_lpc55s16)

        # the copy of the board's numbers against the board's lpc_flm_layout.h; skipped (77) without the board checkout
        set(SPSEC_LPC55S16_REPO "${CMAKE_CURRENT_SOURCE_DIR}/../spsec-participant-lpc55s16" CACHE PATH
            "checkout of the LPC55S16 participant repository (the layout drift test; optional)")
        add_executable(test_flm_layout_drift tests/test_flm_layout_drift.c)
        target_link_libraries(test_flm_layout_drift spsec_core)
        if(EXISTS "${SPSEC_LPC55S16_REPO}/platform/lpc_flm_layout.h")
            target_include_directories(test_flm_layout_drift PRIVATE "${SPSEC_LPC55S16_REPO}/platform")
            target_compile_definitions(test_flm_layout_drift PRIVATE SPSEC_BOARD_LAYOUT_PRESENT=1)
        endif()
        add_test(NAME flm_layout_drift COMMAND test_flm_layout_drift)
        set_tests_properties(flm_layout_drift PROPERTIES SKIP_RETURN_CODE 77)
    endif()

    add_executable(test_nvol_storage_binary tests/test_nvol_storage_binary.c)
    target_link_libraries(test_nvol_storage_binary spsec_core)
    add_test(NAME nvol_storage_binary COMMAND test_nvol_storage_binary)

    add_executable(test_participant_keys_ts tests/test_participant_keys_ts.c)
    target_link_libraries(test_participant_keys_ts spsec_core)
    add_test(NAME participant_keys_ts COMMAND test_participant_keys_ts)

    add_executable(test_comm_key_rederivation tests/test_comm_key_rederivation.c)
    target_link_libraries(test_comm_key_rederivation spsec_core)
    add_test(NAME comm_key_rederivation COMMAND test_comm_key_rederivation)

    add_executable(test_csalt_rederivation tests/test_csalt_rederivation.c)
    target_link_libraries(test_csalt_rederivation spsec_core)
    add_test(NAME csalt_rederivation COMMAND test_csalt_rederivation)

    add_executable(test_sync_broadcast_no_window tests/test_sync_broadcast_no_window.c)
    target_link_libraries(test_sync_broadcast_no_window spsec_core)
    add_test(NAME sync_broadcast_no_window COMMAND test_sync_broadcast_no_window)

    add_executable(test_broadcast_forward_only tests/test_broadcast_forward_only.c)
    target_link_libraries(test_broadcast_forward_only spsec_core)
    add_test(NAME broadcast_forward_only COMMAND test_broadcast_forward_only)

    # Attack PoC, not a test: see formal_verification/poc/.
    add_executable(poc_sync_broadcast_replay EXCLUDE_FROM_ALL
                   formal_verification/poc/poc_sync_broadcast_replay.c)
    target_link_libraries(poc_sync_broadcast_replay spsec_core)
    target_link_options(poc_sync_broadcast_replay PRIVATE
                        -Wl,--wrap=participant_channel_send_spapp_data)

    add_executable(test_spsec_part1_rules tests/test_spsec_part1_rules.c)
    target_link_libraries(test_spsec_part1_rules spsec_core)
    target_link_options(test_spsec_part1_rules PRIVATE
                        -Wl,--wrap=participant_channel_send_spapp_data)
    add_test(NAME spsec_part1_rules COMMAND test_spsec_part1_rules)

    add_executable(test_bystander_drop tests/test_bystander_drop.c)
    target_link_libraries(test_bystander_drop spsec_core)
    target_link_options(test_bystander_drop PRIVATE -Wl,--wrap=participant_channel_receive)
    add_test(NAME bystander_drop COMMAND test_bystander_drop)

    add_executable(test_appdata_aad tests/test_appdata_aad.c)
    target_link_libraries(test_appdata_aad spsec_core)
    add_test(NAME appdata_aad COMMAND test_appdata_aad)

    add_executable(test_spsec_part10_registers tests/test_spsec_part10_registers.c)
    target_link_libraries(test_spsec_part10_registers spsec_core)
    add_test(NAME spsec_part10_registers COMMAND test_spsec_part10_registers)

    add_executable(test_timestamp_reconstruction tests/test_timestamp_reconstruction.c)
    target_link_libraries(test_timestamp_reconstruction spsec_core)
    add_test(NAME timestamp_reconstruction COMMAND test_timestamp_reconstruction)

    add_executable(test_sync_restart_recovery tests/test_sync_restart_recovery.c)
    target_link_libraries(test_sync_restart_recovery spsec_core)
    add_test(NAME sync_restart_recovery COMMAND test_sync_restart_recovery)

    add_executable(test_participant_stop_flag tests/test_participant_stop_flag.c)
    target_link_libraries(test_participant_stop_flag spsec_core)
    add_test(NAME participant_stop_flag COMMAND test_participant_stop_flag)

    add_executable(test_heartbeat_cycle tests/test_heartbeat_cycle.c)
    target_link_libraries(test_heartbeat_cycle spsec_core)
    add_test(NAME heartbeat_cycle COMMAND test_heartbeat_cycle)

    add_executable(test_participant_storage tests/test_participant_storage.c)
    target_link_libraries(test_participant_storage spsec_core)
    add_test(NAME participant_storage COMMAND test_participant_storage)

    add_executable(test_internal_events tests/test_internal_events.c)
    target_link_libraries(test_internal_events spsec_core)
    add_test(NAME internal_events COMMAND test_internal_events)

    add_executable(test_timesync_refresh tests/test_timesync_refresh.c)
    target_link_libraries(test_timesync_refresh spsec_core)
    add_test(NAME timesync_refresh COMMAND test_timesync_refresh)

    add_executable(test_warning_hold_time tests/test_warning_hold_time.c)
    target_link_libraries(test_warning_hold_time spsec_core)
    add_test(NAME warning_hold_time COMMAND test_warning_hold_time)

    add_executable(test_heartbeat_timeouts tests/test_heartbeat_timeouts.c)
    target_link_libraries(test_heartbeat_timeouts spsec_core)
    add_test(NAME heartbeat_timeouts COMMAND test_heartbeat_timeouts)

    add_executable(test_timesync_ready tests/test_timesync_ready.c)
    target_link_libraries(test_timesync_ready spsec_core)
    add_test(NAME timesync_ready COMMAND test_timesync_ready)

    # Known-answer vectors from tests/kat/spsec302_reference.py (SPsec302 v1.44)
    add_executable(test_kat_spsec302 tests/test_kat_spsec302.c)
    target_include_directories(test_kat_spsec302 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_link_libraries(test_kat_spsec302 spsec_core)
    target_link_options(test_kat_spsec302 PRIVATE
                        -Wl,--wrap=participant_channel_send_server_finished)
    add_test(NAME kat_spsec302 COMMAND test_kat_spsec302)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME kat_spsec302_reference_current
                 COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/tests/kat/spsec302_reference.py)
        # Log tag generator and decoder over this checkout's call sites (common with tools/)
        if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/common/tools/tests/test_log_tags.py)
            set(_log_tag_roots common spsec_participant spsec_can_protocol platform src)
            list(TRANSFORM _log_tag_roots PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/)
            string(REPLACE ";" ":" _log_tag_roots "${_log_tag_roots}")
            add_test(NAME log_tags
                     COMMAND ${Python3_EXECUTABLE} -m unittest discover -s common/tools/tests
                     WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
            set_tests_properties(log_tags PROPERTIES ENVIRONMENT "SPSEC_LOG_TAGS_ROOTS=${_log_tag_roots}")
        endif()
    endif()

    add_executable(test_session_handshake tests/test_session_handshake.c)
    target_link_libraries(test_session_handshake spsec_core)
    add_test(NAME session_handshake COMMAND test_session_handshake)

    add_executable(test_register_read tests/test_register_read.c)
    target_link_libraries(test_register_read spsec_core)
    add_test(NAME register_read COMMAND test_register_read)

    add_executable(test_dll_events tests/test_dll_events.c)
    target_link_libraries(test_dll_events spsec_core)
    add_test(NAME dll_events COMMAND test_dll_events)

    add_executable(test_event_loops tests/test_event_loops.c)
    target_link_libraries(test_event_loops spsec_core)
    add_test(NAME event_loops COMMAND test_event_loops)

    add_executable(test_can_link_recovery tests/test_can_link_recovery.c)
    target_link_libraries(test_can_link_recovery spsec_core)
    add_test(NAME can_link_recovery COMMAND test_can_link_recovery)

    find_program(TAMARIN_BIN tamarin-prover)
    find_program(PROVERIF_BIN proverif)
    if(TAMARIN_BIN AND PROVERIF_BIN)
        add_test(NAME formal_verification COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/formal_verification/run_proofs.sh)
        set_tests_properties(formal_verification PROPERTIES TIMEOUT 900)
    endif()

    # scripts/flm_virtual_device.sh (the virtual SPsec device for learn of the backends): argument handling and refusals, fake ip and ps
    add_test(NAME flm_virtual_device_args COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_flm_virtual_device_test.sh)
    set_tests_properties(flm_virtual_device_args PROPERTIES TIMEOUT 300)

    find_program(TSHARK_BIN tshark)
    if(TSHARK_BIN)
        add_test(NAME wireshark_dissector COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_wireshark_dissector_test.sh)
        set_tests_properties(wireshark_dissector PROPERTIES ENVIRONMENT "SPSEC_DISSECTOR=${CMAKE_CURRENT_SOURCE_DIR}/wireshark/spsec.lua" TIMEOUT 30)
        # The live capture (tests/wireshark_live_capture.sh, vcan16-19) needs the Python configurator: run by hand
    endif()

    # The end-to-end scripts tests/run_e2e*.sh drive the participant with the Python configurator (submodule
    # canopens_configurator_python): run by hand, no ctest

    add_executable(test_fallback_decryption tests/test_fallback_decryption.c)
    target_link_libraries(test_fallback_decryption spsec_core)
    add_test(NAME fallback_decryption COMMAND test_fallback_decryption)

    add_executable(test_timer_dynamic_scale tests/test_timer_dynamic_scale.c)
    target_link_libraries(test_timer_dynamic_scale spsec_core)
    add_test(NAME timer_dynamic_scale COMMAND test_timer_dynamic_scale)

    add_executable(test_key_write_ordering tests/test_key_write_ordering.c)
    target_link_libraries(test_key_write_ordering spsec_core)
    add_test(NAME key_write_ordering COMMAND test_key_write_ordering)

    add_executable(test_code_update_abort tests/test_code_update_abort.c)
    target_link_libraries(test_code_update_abort spsec_core)
    add_test(NAME code_update_abort COMMAND test_code_update_abort)

    add_executable(test_sync_timestamp_persist tests/test_sync_timestamp_persist.c)
    target_link_libraries(test_sync_timestamp_persist spsec_core)
    add_test(NAME sync_timestamp_persist COMMAND test_sync_timestamp_persist)

    add_executable(test_nvol_key_protect tests/test_nvol_key_protect.c)
    target_link_libraries(test_nvol_key_protect spsec_core)
    add_test(NAME nvol_key_protect COMMAND test_nvol_key_protect)

    add_executable(test_nvol_corruption tests/test_nvol_corruption.c)
    target_link_libraries(test_nvol_corruption spsec_core)
    add_test(NAME nvol_corruption COMMAND test_nvol_corruption)

    add_executable(test_timesync_auth tests/test_timesync_auth.c)
    target_link_libraries(test_timesync_auth spsec_core)
    add_test(NAME timesync_auth COMMAND test_timesync_auth)
endif()

# Static analysis targets (Linux only)
if(spsec_platform_lower STREQUAL "linux")
    find_program(CPPCHECK cppcheck)
    if(CPPCHECK)
        add_custom_target(cppcheck
            COMMAND ${CPPCHECK} --enable=all
                    --suppress=missingIncludeSystem
                    --suppress=unusedFunction
                    --force
                    --xml --xml-version=2
                    --output-file=${CMAKE_BINARY_DIR}/cppcheck-report.xml
                    ${CMAKE_SOURCE_DIR}/spsec_participant
                    ${CMAKE_SOURCE_DIR}/common
                    ${CMAKE_SOURCE_DIR}/platform
                    ${CMAKE_SOURCE_DIR}/src
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Running cppcheck static analysis"
        )
        message(STATUS "cppcheck: Found - 'cppcheck' target available")
    else()
        message(STATUS "cppcheck: Not found - install to enable static analysis")
    endif()

    find_program(CLANG_TIDY clang-tidy)
    # compile_commands.json is written when the build files are generated, so it does not exist yet in a
    # fresh build directory; the target only runs after a build
    if(CLANG_TIDY)
        # Run clang-tidy only on sources compiled for the active crypto backend
        set(CLANG_TIDY_COMMON_FILES_REL ${COMMON_SOURCES} ${SPSEC_BACKEND_SOURCES})
        list(REMOVE_DUPLICATES CLANG_TIDY_COMMON_FILES_REL)
        set(CLANG_TIDY_COMMON_FILES "")
        foreach(_ctf ${CLANG_TIDY_COMMON_FILES_REL})
            list(APPEND CLANG_TIDY_COMMON_FILES ${CMAKE_SOURCE_DIR}/${_ctf})
        endforeach()

        add_custom_target(clang-tidy
            COMMAND ${CLANG_TIDY} -p ${CMAKE_BINARY_DIR}
                    -checks=-*,clang-analyzer-*,cert-*,misc-*,readability-*
                    # Silence GCC-specific options when parsed by Clang
                    --extra-arg=-Wno-unknown-warning-option
                    ${CMAKE_SOURCE_DIR}/spsec_participant/*.c
                    ${CLANG_TIDY_COMMON_FILES}
                    ${CMAKE_SOURCE_DIR}/platform/*.c
                    ${CMAKE_SOURCE_DIR}/src/*.c
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            COMMENT "Running clang-tidy static analysis"
        )
        message(STATUS "clang-tidy: Found - 'clang-tidy' target available")
    else()
        message(STATUS "clang-tidy: Not found or compile_commands.json missing")
    endif()
endif()

# Installation & Packaging
if(spsec_platform_lower STREQUAL "linux")
    # Install library
    install(TARGETS spsec_core
        ARCHIVE DESTINATION lib
        LIBRARY DESTINATION lib
    )

    # Install headers
    install(DIRECTORY common/hal/include/
        DESTINATION include/spsec/hal
        FILES_MATCHING PATTERN "*.h"
    )
    install(DIRECTORY common/include/
        DESTINATION include/spsec/common
        FILES_MATCHING PATTERN "*.h"
    )
    install(DIRECTORY spsec_participant/include/
        DESTINATION include/spsec/participant
        FILES_MATCHING PATTERN "*.h"
    )
    install(DIRECTORY spsec_can_protocol/include/
        DESTINATION include/spsec/protocol
        FILES_MATCHING PATTERN "*.h"
    )

    # Install executable
    install(TARGETS spsec_participant
        RUNTIME DESTINATION bin
    )

    # With the wolfSSL backend the participant links wolfSSL as a shared library (wolfSSL's own default): ship it
    # and let the installed binary find it next to itself
    if(TARGET wolfssl)
        get_target_property(_spsec_wolf_type wolfssl TYPE)
        if(_spsec_wolf_type STREQUAL "SHARED_LIBRARY")
            install(TARGETS wolfssl LIBRARY DESTINATION lib)
            set_target_properties(spsec_participant PROPERTIES INSTALL_RPATH "$ORIGIN/../lib")
        endif()
    endif()

    # CPack configuration: CPack reads the CPACK_* variables when it is included, so include it last
    set(CPACK_PACKAGE_NAME "spsec-participant")
    set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "CANopenS SPsec Participant")
    set(CPACK_PACKAGE_VENDOR "Hochschule Offenburg - ivESK")
    set(CPACK_PACKAGE_CONTACT "ivESK")
    set(CPACK_GENERATOR "TGZ;DEB")
    include(CPack)
endif()
