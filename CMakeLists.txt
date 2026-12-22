# Copyright (C) 2026 iceman50
#
# Builds the example plugin and packs it into a .dcext2 file:
#
#     cmake -S . -B build
#     cmake --build build --config Release --target dcext2
#
# The package is build/examples/hello/hello.dcext2.
#
# A plugin of your own is built from its own folder, the way the example is (cmake -S <its folder> -B <a build folder>). The
# example's targets are called "hello" and "dcext2", so two plugins that are copies of it must not be added to one build.
# A folder two levels below this one (plugins/<name>/) finds include/ and tools/ by itself; anywhere else, give
# -DDCAPI2_SDK=<this folder>.
cmake_minimum_required(VERSION 3.16)
project(plugin_dcapi2 LANGUAGES CXX)

add_subdirectory(examples/hello)
