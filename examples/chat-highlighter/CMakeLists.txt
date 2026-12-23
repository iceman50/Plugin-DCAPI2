# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Chat Highlighter example and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/chat_highlighter.dcext2 is the package to install in NoxDC++ (File > Plugins > Add, or double-click it).
cmake_minimum_required(VERSION 3.16)
project(dcapi2_chat_highlighter CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

dcapi2_add_plugin(chat_highlighter
    SOURCES chat_highlighter.cpp
    MANIFEST info.xml)
