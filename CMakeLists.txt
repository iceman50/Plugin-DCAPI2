# Copyright (C) 2026 iceman50
#
# Builds the example plugins and packs them into .dcext2 files:
#
#     cmake -S . -B build
#     cmake --build build --config Release --target dcext2_all
#
# The packages are build/examples/<example>/<name>.dcext2 (the Hello example's is build/examples/hello/hello.dcext2). One example
# can be built alone: --target dcext2 is Hello, and --target <name>_dcext2 any of the others (buddy_alert_dcext2, ...).
#
# A plugin of your own is built from its own folder, the way the examples are (cmake -S <its folder> -B <a build folder>); the
# examples other than Hello show how to do that with cmake/dcapi2_plugin.cmake in a few lines. A folder two levels below this
# one (plugins/<name>/) finds include/ and tools/ by itself; anywhere else, give -DDCAPI2_SDK=<this folder>.
#
#     -DDCAPI2_WERROR=ON       treat warnings in the examples (and the tests) as errors
#     -DDCAPI2_BUILD_TESTS=ON  also build the tests; run them with ctest (tests/README.md)
cmake_minimum_required(VERSION 3.16)
project(plugin_dcapi2 LANGUAGES CXX)

# Hello builds on its own, with nothing but the header: it is the smallest plugin there is.
add_subdirectory(examples/hello)

# The others share cmake/dcapi2_plugin.cmake and the helpers in examples/common.
foreach(example IN ITEMS buddy-alert chat-highlighter chat-filter download-butler stats-logger release-watcher wire-tap now-playing
    hub-sentinel workbench)
    add_subdirectory(examples/${example})
endforeach()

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
