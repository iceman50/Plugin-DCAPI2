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
dcapi2_plugin_test(nowplaying  now_playing)
dcapi2_plugin_test(sentinel    hub_sentinel)
dcapi2_plugin_test(workbench   workbench)

# The parts of Hub Sentinel that have no host to talk to (examples/hub-sentinel/sentinel_core.hpp), and random input into its parsers.
add_executable(sentinel_units sentinel_units.cpp)
target_include_directories(sentinel_units PRIVATE "${PROJECT_SOURCE_DIR}/examples/hub-sentinel" "${PROJECT_SOURCE_DIR}/examples/common")
target_compile_features(sentinel_units PRIVATE cxx_std_17)
target_link_libraries(sentinel_units PRIVATE Threads::Threads)
dcapi2_test_flags(sentinel_units)
add_test(NAME sentinel_units COMMAND sentinel_units)

# The parts of the DCAPI2 Workbench that have no host to talk to (examples/workbench/wb_core.hpp): every record at every size, and
# random input.
add_executable(workbench_units workbench_units.cpp)
target_include_directories(workbench_units PRIVATE "${PROJECT_SOURCE_DIR}/examples/workbench" "${PROJECT_SOURCE_DIR}/examples/common"
    "${PROJECT_SOURCE_DIR}/include")
target_compile_features(workbench_units PRIVATE cxx_std_17)
target_link_libraries(workbench_units PRIVATE Threads::Threads)
dcapi2_test_flags(workbench_units)
add_test(NAME workbench_units COMMAND workbench_units)

# Now Playing: its test talks to servers on this computer through the plugin's own socket code (examples/now-playing/np_net.hpp).
target_include_directories(test_nowplaying PRIVATE "${PROJECT_SOURCE_DIR}/examples/now-playing" "${PROJECT_SOURCE_DIR}/examples/common")
if(WIN32 AND NOT MSVC)
    target_link_libraries(test_nowplaying PRIVATE ws2_32)
endif()

# The parts of Now Playing that have no host to talk to: templates, patterns, the D-Bus encoder and reader, the parsers, the sockets
# and the thread that asks the players. Without arguments it runs everything that needs nothing from outside.
add_executable(nowplaying_units nowplaying_units.cpp)
target_include_directories(nowplaying_units PRIVATE "${PROJECT_SOURCE_DIR}/examples/now-playing" "${PROJECT_SOURCE_DIR}/examples/common" "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(nowplaying_units PRIVATE cxx_std_17)
target_link_libraries(nowplaying_units PRIVATE Threads::Threads)
if(WIN32 AND NOT MSVC)
    target_link_libraries(nowplaying_units PRIVATE ws2_32)
endif()
dcapi2_test_flags(nowplaying_units)
if(WIN32)
    # On Windows the sources read windows and Winamp's IPC messages: fake_winplayer is a window with a class and a title (and, if asked,
    # Winamp's answers), which the test copies to the name of the program it stands for.
    add_executable(fake_winplayer fake_winplayer.cpp)
    dcapi2_test_flags(fake_winplayer)
    add_dependencies(nowplaying_units fake_winplayer)
    add_test(NAME nowplaying_units COMMAND nowplaying_units "$<TARGET_FILE:fake_winplayer>")
else()
    add_test(NAME nowplaying_units COMMAND nowplaying_units)
endif()

# On Linux the same program is run against a pretend MPRIS player on a private session bus (run_mpris_test.sh starts both), so that
# the D-Bus code talks to a real dbus-daemon. Registered only where the tools for it are.
if(UNIX AND NOT APPLE)
    find_program(DCAPI2_DBUS_RUN_SESSION dbus-run-session)
    find_program(DCAPI2_DBUS_SEND dbus-send)
    find_package(Python3 COMPONENTS Interpreter)
    if(DCAPI2_DBUS_RUN_SESSION AND DCAPI2_DBUS_SEND AND Python3_FOUND)
        add_test(NAME nowplaying_mpris COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_mpris_test.sh" "${CMAKE_CURRENT_SOURCE_DIR}/fake_mpris.py"
            "$<TARGET_FILE:nowplaying_units>")
        # And the plugin itself, loaded by the mock host, with those players as its source.
        add_test(NAME nowplaying_mpris_plugin COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/run_mpris_test.sh" "${CMAKE_CURRENT_SOURCE_DIR}/fake_mpris.py"
            "$<TARGET_FILE:test_nowplaying>" "${PROJECT_SOURCE_DIR}" "$<TARGET_FILE_DIR:now_playing>")
        set_tests_properties(nowplaying_mpris nowplaying_mpris_plugin PROPERTIES TIMEOUT 300)
    else()
        message(STATUS "Now Playing: the MPRIS test is not registered (it needs dbus-run-session, dbus-send and python3)")
    endif()
endif()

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
