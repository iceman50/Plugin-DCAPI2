# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The tests of the examples. Included by the top-level CMakeLists.txt when DCAPI2_BUILD_TESTS is ON:
#
#     cmake -S . -B build -DDCAPI2_BUILD_TESTS=ON
#     cmake --build build
#     ctest --test-dir build --output-on-failure        (add -C Release with a Visual Studio generator)
#
# mockhost.* is a stand-in for NoxDC++: it loads the real library of a plugin and answers its calls by the rules of the program
# (capabilities, limits, threads). Each test_<name>.cpp runs one plugin against it. See README.md in this folder.

find_package(Threads REQUIRED)

add_library(dcapi2_mockhost STATIC mockhost.cpp)
target_include_directories(dcapi2_mockhost PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${PROJECT_SOURCE_DIR}/include")
target_compile_features(dcapi2_mockhost PUBLIC cxx_std_17)
target_link_libraries(dcapi2_mockhost PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

# One flag set for everything here (the examples have their own, in cmake/dcapi2_plugin.cmake).
function(dcapi2_test_flags target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -Wall -Wextra)
        if(DCAPI2_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
        target_compile_options(${target} PRIVATE /utf-8 /W4 /permissive-)
        if(DCAPI2_WERROR)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    endif()
    if(MINGW)
        # Nothing of the compiler's runtime to find next to the test program.
        target_link_options(${target} PRIVATE -static)
    endif()
endfunction()
dcapi2_test_flags(dcapi2_mockhost)

# test_<name>.cpp loads the library of <plugin> from the folder it was built in, with the manifest, sounds and so on of its
# example (<repository>/examples/<folder>/) as the program would find them once installed.
function(dcapi2_plugin_test name plugin)
    add_executable(test_${name} test_${name}.cpp)
    target_link_libraries(test_${name} PRIVATE dcapi2_mockhost)
    dcapi2_test_flags(test_${name})
    add_dependencies(test_${name} ${plugin})
    add_test(NAME ${name} COMMAND test_${name} "${PROJECT_SOURCE_DIR}" "$<TARGET_FILE_DIR:${plugin}>")
    set_tests_properties(${name} PROPERTIES TIMEOUT 900)
endfunction()

dcapi2_plugin_test(hello       hello)
dcapi2_plugin_test(buddy       buddy_alert)
dcapi2_plugin_test(highlighter chat_highlighter)
dcapi2_plugin_test(filter      chat_filter)
dcapi2_plugin_test(butler      download_butler)
dcapi2_plugin_test(stats       stats_logger)
dcapi2_plugin_test(releases    release_watcher)
dcapi2_plugin_test(wiretap     wire_tap)

# The helpers the examples share (text, searching, JSON), tested on their own: once as they are, once with the fallback that
# does not use std::from_chars for numbers (what a library without floating-point from_chars gets).
add_executable(util_test util_test.cpp)
target_include_directories(util_test PRIVATE "${PROJECT_SOURCE_DIR}/examples/common")
target_compile_features(util_test PRIVATE cxx_std_17)
dcapi2_test_flags(util_test)
add_test(NAME util COMMAND util_test)

add_executable(util_test_no_from_chars util_test.cpp)
target_include_directories(util_test_no_from_chars PRIVATE "${PROJECT_SOURCE_DIR}/examples/common")
target_compile_features(util_test_no_from_chars PRIVATE cxx_std_17)
target_compile_definitions(util_test_no_from_chars PRIVATE DCX_JSON_NO_FROM_CHARS)
dcapi2_test_flags(util_test_no_from_chars)
add_test(NAME util_no_from_chars COMMAND util_test_no_from_chars)
