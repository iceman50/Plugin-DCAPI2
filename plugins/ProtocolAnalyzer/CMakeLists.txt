# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds Protocol Analyzer and packs it:
#
#     cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=<the folder of Qt 6>
#     cmake --build build --target dcext2
#
# build/ProtocolAnalyzer.dcext2 is the package to install: add it in a program that has DCAPI2.
#
# It needs Qt 6.8 or later (Widgets). On Linux that is the Qt of the system, which the plugin shares with the program it is loaded into. On
# Windows it has to be a static Qt, which becomes a part of the plugin: nothing is installed next to it, and it does not matter
# which Qt the program has, or whether it has any.
cmake_minimum_required(VERSION 3.21)
project(ProtocolAnalyzer CXX)

set(DCAPI2_SDK "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "The folder of the DCAPI2 SDK")
include("${DCAPI2_SDK}/cmake/dcapi2_plugin.cmake")

find_package(Threads REQUIRED)
find_package(Qt6 6.8 REQUIRED COMPONENTS Widgets)
if(WIN32)
    get_target_property(qt_type Qt6::Core TYPE)
    if(NOT qt_type STREQUAL "STATIC_LIBRARY")
        message(FATAL_ERROR "Protocol Analyzer needs a static Qt on Windows, and the one in ${Qt6_DIR} is not")
    endif()
endif()

if(UNIX)
    # Qt brings the libstdc++ of the system along. A second one inside the plugin (tools/build-dist.py --static-runtime) would be one too many.
    string(REGEX REPLACE "-static-lib(stdc\\+\\+|gcc)" "" CMAKE_MODULE_LINKER_FLAGS_RELEASE "${CMAKE_MODULE_LINKER_FLAGS_RELEASE}")
endif()

set(CMAKE_AUTORCC ON)
dcapi2_add_plugin(ProtocolAnalyzer
    SOURCES
        src/AnalyzerWindow.cpp
        src/CaptureBuilder.cpp
        src/CaptureEngine.cpp
        src/HostBridge.cpp
        src/Inspector.cpp
        src/LogFile.cpp
        src/LogPath.cpp
        src/MessageList.cpp
        src/MessageModel.cpp
        src/Palette.cpp
        src/Plugin.cpp
        src/PreferencesDialog.cpp
        src/ProtocolAnalyzer.cpp
        src/ProtocolDefinitions.cpp
        src/QtRuntime.cpp
        src/Settings.cpp
        src/TextConv.cpp
        src/Theme.cpp
        src/TimestampFormat.cpp
        resources/resources.qrc
    MANIFEST info.xml
    FILES protocol-definitions.xml LICENSE.txt THIRD-PARTY.txt)
target_compile_definitions(ProtocolAnalyzer PRIVATE QT_NO_KEYWORDS)
target_link_libraries(ProtocolAnalyzer PRIVATE Qt6::Widgets Threads::Threads)
if(WIN32)
    # The two platforms that QtRuntime.cpp can choose from: windows, and the one without a screen for the tests.
    target_link_libraries(ProtocolAnalyzer PRIVATE Qt6::QWindowsIntegrationPlugin Qt6::QOffscreenIntegrationPlugin)
    if(MINGW)
        # Without this the symbols of Qt are four fifths of the library.
        target_link_options(ProtocolAnalyzer PRIVATE "$<$<NOT:$<CONFIG:Debug>>:-s>")
    endif()
endif()
