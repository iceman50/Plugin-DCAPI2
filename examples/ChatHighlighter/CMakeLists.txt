# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Chat Highlighter example and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/ChatHighlighter.dcext2 is the package to install: add it in a program that has DCAPI2.
cmake_minimum_required(VERSION 3.16)
project(ChatHighlighter CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

dcapi2_add_plugin(ChatHighlighter
    SOURCES ChatHighlighter.cpp
    MANIFEST info.xml)
