# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The build of a DCAPI2 plugin: a shared library with the flags a plugin needs, and a target that packs it into a .dcext2 file.
# The examples use it so that each CMakeLists.txt is a few lines, and so that all of them can be part of one build.
#
#     include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")
#     dcapi2_add_plugin(my_plugin
#         SOURCES my_plugin.cpp
#         MANIFEST info.xml
#         FILES chime.wav)            # optional: files installed next to the plugin, as listed in the manifest
#
# This makes two targets: `my_plugin` (the library) and `my_plugin_dcext2` (the package, <build folder>/my_plugin.dcext2).
# When the plugin's folder is the top of the build, a target called `dcext2` builds the package too.
#
# Variables: DCAPI2_SDK is the folder of the SDK (it has include/dcapi2.h); DCAPI2_WERROR turns warnings into errors.
#
# What leaves the library: only dcapi2_plugin_describe, dcapi2_plugin_start and dcapi2_plugin_stop. Hidden visibility does it for
# the plugin's own code; on Linux dcapi2_exports.map (a linker version script) does it for what the C++ runtime would add (a header-only
# template can leave a symbol of libstdc++ in the table), and on Windows the DCAPI2_PLUGIN macro exports the three by itself.

# (No cmake_minimum_required here: it would reset the policies of the file that includes this one. CMake 3.16 is enough.)
set(DCAPI2_CMAKE_DIR "${CMAKE_CURRENT_LIST_DIR}")

option(DCAPI2_WERROR "Treat compiler warnings in the plugins as errors" OFF)

function(dcapi2_add_plugin name)
    cmake_parse_arguments(PLUGIN "" "MANIFEST" "SOURCES;FILES" ${ARGN})
    if(NOT PLUGIN_SOURCES OR NOT PLUGIN_MANIFEST)
        message(FATAL_ERROR "dcapi2_add_plugin(${name}): SOURCES and MANIFEST are required")
    endif()

    # The SDK folder has include/dcapi2.h and include/dcapi2.hpp. In the NoxDC++ source tree dcapi2.h lives in dcpp/plugins.
    if(NOT DCAPI2_SDK)
        set(DCAPI2_SDK "${DCAPI2_CMAKE_DIR}/.." CACHE PATH "The folder of the DCAPI2 SDK")
    endif()
    set(include_dirs "${DCAPI2_SDK}/include")
    if(NOT EXISTS "${DCAPI2_SDK}/include/dcapi2.h")
        set(core_include "${DCAPI2_SDK}/../../dcpp/plugins")
        if(NOT EXISTS "${core_include}/dcapi2.h")
            message(FATAL_ERROR "dcapi2.h is not in ${DCAPI2_SDK}/include: set DCAPI2_SDK to the SDK folder")
        endif()
        list(APPEND include_dirs "${core_include}")
    endif()
    # Helpers shared by the examples (text, searching, JSON): examples/common in the SDK.
    if(EXISTS "${DCAPI2_SDK}/examples/common/plugin_util.hpp")
        list(APPEND include_dirs "${DCAPI2_SDK}/examples/common")
    endif()

    add_library(${name} MODULE ${PLUGIN_SOURCES})
    target_include_directories(${name} PRIVATE ${include_dirs})
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        # Only the three dcapi2_plugin_* functions should leave the library.
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        # Only a C interface crosses into the program, so on Windows the plugin carries its own C++ runtime (MSVC /MT here, -static
        # below for MinGW): nothing to install next to it. On Linux this build uses the system's libstdc++ (tools/build-dist.py --static-runtime links it in).
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    if(MINGW)
        target_link_options(${name} PRIVATE -static-libgcc -static-libstdc++ -static)
    endif()
    if(UNIX AND NOT APPLE)
        # Exactly the three entry points leave the library, whatever the headers it includes say.
        target_link_options(${name} PRIVATE "LINKER:--version-script=${DCAPI2_CMAKE_DIR}/dcapi2_exports.map")
        set_property(TARGET ${name} APPEND PROPERTY LINK_DEPENDS "${DCAPI2_CMAKE_DIR}/dcapi2_exports.map")
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic)
        if(DCAPI2_WERROR)
            target_compile_options(${name} PRIVATE -Werror)
        endif()
    endif()
    if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
        # The API takes UTF-8. /utf-8 reads the source as UTF-8 and encodes string literals as UTF-8; without it MSVC uses the
        # system's ANSI code page, and a literal with a non-ASCII character would reach the program as text that is not UTF-8.
        target_compile_options(${name} PRIVATE /utf-8 /W4 /permissive-)
        if(DCAPI2_WERROR)
            target_compile_options(${name} PRIVATE /WX)
        endif()
    endif()

    # The package: info.xml plus the library for this platform (and the extra files).
    find_package(Python3 COMPONENTS Interpreter)
    if(NOT Python3_FOUND)
        return()
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64|X86_64)$")
        set(arch x64)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64)$")
        set(arch arm64)
    else()
        message(WARNING "The processor ${CMAKE_SYSTEM_PROCESSOR} has no dcext2 platform: the package of ${name} is not made")
        return()
    endif()
    if(WIN32)
        set(platform "pe-${arch}")
    else()
        set(platform "elf-${arch}")
    endif()

    set(file_args "")
    foreach(file IN LISTS PLUGIN_FILES)
        list(APPEND file_args --file "${CMAKE_CURRENT_SOURCE_DIR}/${file}=${file}")
    endforeach()
    add_custom_target(${name}_dcext2
        COMMAND "${Python3_EXECUTABLE}" "${DCAPI2_SDK}/tools/dcext2-pack.py"
            --manifest "${CMAKE_CURRENT_SOURCE_DIR}/${PLUGIN_MANIFEST}"
            --binary "${platform}=$<TARGET_FILE:${name}>"
            ${file_args}
            -o "${CMAKE_CURRENT_BINARY_DIR}/${name}.dcext2"
        VERBATIM)
    add_dependencies(${name}_dcext2 ${name})
    set_property(GLOBAL APPEND PROPERTY DCAPI2_PLUGIN_PACKAGES ${name}_dcext2)

    if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR AND NOT TARGET dcext2)
        add_custom_target(dcext2 DEPENDS ${name}_dcext2)
    endif()
endfunction()
