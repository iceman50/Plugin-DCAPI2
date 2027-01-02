# Copyright (C) 2026 iceman50
#
# Builds the plugins and packs them into .dcext2 files:
#
#     cmake -S . -B build
#     cmake --build build --config Release --target dcext2_all
#
# The packages are build/examples/<example>/<name>.dcext2 (the Hello example's is build/examples/Hello/Hello.dcext2). One example
# can be built alone: --target dcext2 is Hello, and --target <name>_dcext2 any of the others (BuddyAlert_dcext2, ...).
# Protocol Analyzer is build/plugins/ProtocolAnalyzer/ProtocolAnalyzer.dcext2, where there is a Qt to build it with.
#
# A plugin of your own is built from its own folder, the way the examples are (cmake -S <its folder> -B <a build folder>); the
# examples other than Hello show how to do that with cmake/dcapi2_plugin.cmake in a few lines. A folder two levels below this
# one (plugins/<name>/) finds include/ and tools/ by itself; anywhere else, give -DDCAPI2_SDK=<this folder>.
#
#     -DDCAPI2_WERROR=ON       treat warnings in the examples (and the tests) as errors
#     -DDCAPI2_BUILD_TESTS=ON  also build the tests; run them with ctest (tests/README.md)
#     -DDCAPI2_QT_PLUGINS=OFF  leave out the plugins that need Qt, even where there is one
cmake_minimum_required(VERSION 3.16)
project(plugin_dcapi2 LANGUAGES CXX)

# Hello builds on its own, with nothing but the header: it is the smallest plugin there is.
add_subdirectory(examples/Hello)

# The others share cmake/dcapi2_plugin.cmake and the helpers in examples/common.
foreach(example IN ITEMS BuddyAlert ChatHighlighter ChatFilter DownloadButler StatsLogger ReleaseWatcher WireTap NowPlaying
    HubSentinel Workbench)
    add_subdirectory(examples/${example})
endforeach()

# The plugins that are more than examples. Protocol Analyzer has a window made with Qt 6.8 or later, so it is built where there is one. On
# Windows that is a static one, because it becomes a part of the plugin (-DCMAKE_PREFIX_PATH=<its folder>).
option(DCAPI2_QT_PLUGINS "Build the plugins that need Qt 6, where there is one" ON)
set(analyzer_qt FALSE)
if(DCAPI2_QT_PLUGINS)
    find_package(Qt6 6.8 QUIET COMPONENTS Widgets)
    set(analyzer_qt ${Qt6Widgets_FOUND})
    if(analyzer_qt AND WIN32)
        get_target_property(qt_type Qt6::Core TYPE)
        if(NOT qt_type STREQUAL "STATIC_LIBRARY")
            set(analyzer_qt FALSE)
        endif()
    endif()
    if(NOT analyzer_qt)
        message(STATUS "Protocol Analyzer is left out: it needs Qt 6.8 or later (on Windows a static one), see plugins/ProtocolAnalyzer/README.md")
    endif()
endif()
if(analyzer_qt)
    add_subdirectory(plugins/ProtocolAnalyzer)
endif()

# The tests of the examples (a stand-in for the program, and one suite per plugin): -DDCAPI2_BUILD_TESTS=ON, then ctest. See tests/README.md.
option(DCAPI2_BUILD_TESTS "Build the tests of the examples" OFF)
if(DCAPI2_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Every package, with one target.
get_property(dcapi2_packages GLOBAL PROPERTY DCAPI2_PLUGIN_PACKAGES)
add_custom_target(dcext2_all)
if(TARGET dcext2)
    add_dependencies(dcext2_all dcext2)
endif()
if(dcapi2_packages)
    add_dependencies(dcext2_all ${dcapi2_packages})
endif()
