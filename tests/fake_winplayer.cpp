/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// A pretend media player for the Windows tests of Now Playing: one window with a class and a title, which is all that most players show
// of themselves from outside, and (with --winamp) the answers of Winamp's window to its IPC messages. The test copies this program to
// the name of the player it wants to be (vlc.exe, spotify.exe), because the plugin looks at the name of the program that owns a window.
//
//   fake_winplayer --class NAME --title TEXT [--winamp STATE,POSITION_MS,LENGTH_S,BITRATE] [--hang MS]
//
// STATE is Winamp's: 1 playing, 3 paused, 0 stopped. --hang makes it stop answering for that long after the window is up. It ends by
// itself after a minute, so that a test that dies does not leave it behind.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using std::wstring;

namespace {

bool g_winamp = false;
LRESULT g_state = 0, g_position = -1, g_length = -1, g_bitrate = 0;

wstring wide(const char* utf8) {
	const int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
	wstring out(n > 0 ? static_cast<size_t>(n) - 1 : 0, L'\0');
	if(n > 1) ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, &out[0], n);
	return out;
}

LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
	if(message == WM_USER && g_winamp) {
		switch(lparam) {
		case 104: return g_state;                                       // IPC_ISPLAYING
		case 105: return wparam == 0 ? g_position : g_length;           // IPC_GETOUTPUTTIME
		case 126: return wparam == 1 ? g_bitrate : 0;                   // IPC_GETINFO
		default: return 0;
		}
	}
	if(message == WM_TIMER || message == WM_DESTROY) { ::PostQuitMessage(0); return 0; }
	return ::DefWindowProcW(window, message, wparam, lparam);
}

} // namespace

int main(int argc, char** argv) {
	const char* className = "FakePlayer";
	const char* title = "Fake Player";
	DWORD hang = 0;
	for(int i = 1; i < argc; ++i) {
		const bool more = i + 1 < argc;
		if(!strcmp(argv[i], "--class") && more) className = argv[++i];
		else if(!strcmp(argv[i], "--title") && more) title = argv[++i];
		else if(!strcmp(argv[i], "--hang") && more) hang = static_cast<DWORD>(atol(argv[++i]));
		else if(!strcmp(argv[i], "--winamp") && more) {
			g_winamp = true;
			// STATE,POSITION_MS,LENGTH_S,BITRATE: four numbers; the last ones may be left out
			LRESULT* const fields[4] = { &g_state, &g_position, &g_length, &g_bitrate };
			const char* at = argv[++i];
			for(LRESULT* field: fields) {
				char* end = nullptr;
				*field = static_cast<LRESULT>(strtoll(at, &end, 10));
				if(end == at || *end != ',') break;
				at = end + 1;
			}
		}
	}
	const wstring cls = wide(className), text = wide(title);
	WNDCLASSW wc {};
	wc.lpfnWndProc = procedure;
	wc.hInstance = ::GetModuleHandleW(nullptr);
	wc.lpszClassName = cls.c_str();
	if(!::RegisterClassW(&wc)) return 2;
	// Off the screen, but visible as far as the system is concerned (a hidden window is not looked at).
	const HWND window = ::CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, cls.c_str(), text.c_str(), WS_POPUP | WS_VISIBLE, -3000, -3000, 100, 50, nullptr, nullptr, wc.hInstance, nullptr);
	if(!window) return 3;
	::SetTimer(window, 1, 60000, nullptr);
	if(hang) ::Sleep(hang);                                             // not answering: no message is taken meanwhile
	MSG msg;
	while(::GetMessageW(&msg, nullptr, 0, 0) > 0) {
		::TranslateMessage(&msg);
		::DispatchMessageW(&msg);
	}
	return 0;
}
