# Copyright (C) 2026 iceman50
#
# Builds the Hello example of the DCAPI2 SDK and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/hello.dcext2 is the package to install in NoxDC++ (File > Plugins > Add, or double-click it).
cmake_minimum_required(VERSION 3.16)
project(dcapi2_hello CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Only the three dcapi2_plugin_* functions should leave the library.
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
# Only a C interface crosses into the program, so the plugin carries its own C++ runtime: nothing to install next to it.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# The SDK folder has include/dcapi2.hpp and include/dcapi2.h. In the NoxDC++ source tree dcapi2.h lives in dcpp/plugins.
set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
set(dcapi2_include "${DCAPI2_SDK}/include")
if(NOT EXISTS "${DCAPI2_SDK}/include/dcapi2.h")
    set(core_include "${DCAPI2_SDK}/../../dcpp/plugins")
    if(NOT EXISTS "${core_include}/dcapi2.h")
        message(FATAL_ERROR "dcapi2.h is not in ${DCAPI2_SDK}/include: set DCAPI2_SDK to the SDK folder")
    endif()
    list(APPEND dcapi2_include "${core_include}")
endif()

add_library(hello MODULE hello.cpp)
target_include_directories(hello PRIVATE ${dcapi2_include})
set_target_properties(hello PROPERTIES PREFIX "")
if(MINGW)
    target_link_options(hello PRIVATE -static-libgcc -static-libstdc++ -static)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(hello PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    # The API takes UTF-8. /utf-8 reads the source as UTF-8 and encodes string literals as UTF-8; without it MSVC uses the
    # system's ANSI code page, and a literal with a non-ASCII character would reach the program as text that is not UTF-8.
    target_compile_options(hello PRIVATE /utf-8 /W4 /permissive-)
endif()

# The package: info.xml plus the library for this platform.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64|X86_64)$")
        set(dcext2_arch x64)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64)$")
        set(dcext2_arch arm64)
    else()
        message(WARNING "The processor ${CMAKE_SYSTEM_PROCESSOR} has no dcext2 platform: the dcext2 target is not made")
    endif()
    if(dcext2_arch)
        if(WIN32)
            set(dcext2_platform "pe-${dcext2_arch}")
        else()
            set(dcext2_platform "elf-${dcext2_arch}")
        endif()
        add_custom_target(dcext2
            COMMAND "${Python3_EXECUTABLE}" "${DCAPI2_SDK}/tools/dcext2-pack.py"
                --manifest "${CMAKE_CURRENT_LIST_DIR}/info.xml"
                --binary "${dcext2_platform}=$<TARGET_FILE:hello>"
                -o "${CMAKE_CURRENT_BINARY_DIR}/hello.dcext2"
            DEPENDS hello VERBATIM)
    endif()
endif()
