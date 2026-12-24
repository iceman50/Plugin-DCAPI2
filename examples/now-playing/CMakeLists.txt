# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Now Playing example and packs it:
#
#     cmake -S . -B build
#     cmake --build build --target dcext2
#
# build/now_playing.dcext2 is the package to install in NoxDC++ (File > Plugins > Add, or double-click it).
cmake_minimum_required(VERSION 3.16)
project(dcapi2_now_playing CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

dcapi2_add_plugin(now_playing
    SOURCES now_playing.cpp
    MANIFEST info.xml)

# The plugin has a thread of its own (it asks the players, which means waiting for other programs) and talks to players on this
# computer over sockets (VLC's web interface, MPD) and, on Windows, to windows (Winamp and the title bars of other players).
# Winsock is linked here for MinGW (MSVC takes it from a pragma in np_net.hpp); threads are Threads::Threads where a system needs a flag.
find_package(Threads REQUIRED)
target_link_libraries(now_playing PRIVATE Threads::Threads)
if(WIN32 AND NOT MSVC)
    target_link_libraries(now_playing PRIVATE ws2_32)
endif()
