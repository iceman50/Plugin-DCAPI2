# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Release Watcher example and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/release_watcher.dcext2 is the package to install in NoxDC++ (File > Plugins > Add, or double-click it).
cmake_minimum_required(VERSION 3.16)
project(dcapi2_release_watcher CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

dcapi2_add_plugin(release_watcher
    SOURCES release_watcher.cpp
    MANIFEST info.xml)
