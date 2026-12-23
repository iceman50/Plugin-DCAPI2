# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Download Butler example and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/download_butler.dcext2 is the package to install in NoxDC++ (File > Plugins > Add, or double-click it).
cmake_minimum_required(VERSION 3.16)
project(dcapi2_download_butler CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

dcapi2_add_plugin(download_butler
    SOURCES download_butler.cpp
    MANIFEST info.xml
    FILES done.wav)
