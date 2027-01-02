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

// A minimal test frame for the plugin tests.
#pragma once

#include "mockhost.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

using std::string, std::to_string;
using std::vector;
using std::lock_guard, std::mutex;
using std::cerr, std::cout, std::endl;
namespace fs = std::filesystem;

inline int g_failures = 0, g_checks = 0;
#define CHECK(cond) do { ++g_checks; if(!(cond)) { ++g_failures; std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++g_checks; const auto va_ = (a); const auto vb_ = (b); if(!(va_ == vb_)) { ++g_failures; std::cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << va_ << "] vs [" << vb_ << "]\n"; } } while(0)
#define CHECK_CONTAINS(hay, needle) do { ++g_checks; const std::string h_ = (hay); if(h_.find(needle) == std::string::npos) { ++g_failures; std::cerr << __FILE__ << ":" << __LINE__ << ": [" << h_ << "] does not contain [" #needle "]\n"; } } while(0)
#define TEST(name) static void name(); static struct Reg_##name { Reg_##name() { tests().push_back({ #name, &name }); } } reg_##name; static void name()

struct TestCase { const char* name; void (*fn)(); };
inline vector<TestCase>& tests() { static vector<TestCase> t; return t; }

// Where things are: argv[1] is the repository, argv[2] the folder with the built library.
struct Paths {
	string repo, build;
};
inline Paths& paths() { static Paths p; return p; }

inline string libraryName(const string& base) {
#ifdef _WIN32
	return base + ".dll";
#else
	return base + ".so";
#endif
}

// A temporary data folder of the plugin.
inline string tempDir(const string& tag) {
	auto dir = fs::temp_directory_path() / ("dcapi2-test-" + tag);
	fs::remove_all(dir);
	fs::create_directories(dir);
	return dir.generic_string() + "/";
}

// `where` is the folder of the repository that has the folder of the plugin: examples or plugins.
inline mock::Options options(const string& folder, const string& library, const string& tag = "data", const string& where = "examples") {
	mock::Options o;
	o.library = paths().build + "/" + libraryName(library);
	o.installDir = paths().repo + "/" + where + "/" + folder + "/";
	o.manifest = o.installDir + "info.xml";
	o.dataDir = tempDir(folder + "-" + tag);
	return o;
}

// A CID: 39 characters of base32, different for each n.
inline string cid(unsigned n) {
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	string out;
	unsigned v = n * 2654435761u + 12345u;
	for(int i = 0; i < 39; ++i) { out += alphabet[v % 32]; v = v / 32 + static_cast<unsigned>(i) * 7919u + n; }
	return out;
}

// No call of the plugin may have failed for a reason that is the plugin's own mistake.
inline bool noMistakes(const mock::Mock& m, string* why = nullptr) {
	bool ok = true;
	lock_guard<mutex> lock(const_cast<mock::Mock&>(m).threadMutex);       // (only to be tidy: the log has its own lock)
	for(const auto& c: m.statusLog) {
		switch(c.status) {
		case DCAPI2_E_ARG: case DCAPI2_E_STATE: case DCAPI2_E_TYPE: case DCAPI2_E_STALE: case DCAPI2_E_LIMIT: case DCAPI2_E_FAIL:
			ok = false;
			if(why) *why += c.fn + ":" + to_string(c.status) + " ";
			break;
		default: break;
		}
	}
	return ok;
}
#define CHECK_NO_MISTAKES(m) do { std::string why_; ++g_checks; if(!noMistakes(m, &why_)) { ++g_failures; std::cerr << __FILE__ << ":" << __LINE__ << ": the plugin made calls that failed: " << why_ << "\n"; } } while(0)

// While the plugin stops the host has already revoked everything, so the only calls it may make then are the ones that give
// back what it holds (and those are answered E_STATE, harmlessly). Anything else was a call that could not have worked.
inline bool stoppedCleanly(const mock::Mock& m, string* why = nullptr) {
	bool ok = true;
	for(const auto& c: m.stoppingLog) {
		if(c.fn == "unsubscribe" || c.fn == "menu_remove" || c.fn == "log_close" || c.fn == "unregister_command" || c.fn == "http_cancel") continue;
		ok = false;
		if(why) *why += c.fn + " ";
	}
	return ok;
}
#define CHECK_STOPPED_CLEANLY(m) do { std::string why_; ++g_checks; if(!stoppedCleanly(m, &why_)) { ++g_failures; std::cerr << __FILE__ << ":" << __LINE__ << ": the plugin made calls while stopping that cannot work: " << why_ << "\n"; } } while(0)

inline int runTests(int argc, char** argv, const char* only = nullptr) {
	if(argc < 3) { cerr << "usage: test <repo> <build folder> [test name]\n"; return 2; }
	paths().repo = argv[1];
	paths().build = argv[2];
	if(argc > 3) only = argv[3];
	int ran = 0;
	for(const auto& t: tests()) {
		if(only && string(t.name) != only) continue;
		const int before = g_failures;
		cerr << "[ RUN ] " << t.name << endl;
		t.fn();
		++ran;
		cerr << (g_failures == before ? "[  OK ] " : "[FAIL ] ") << t.name << endl;
	}
	if(!only) cerr << "capabilities: listed [" << mock::capabilityNames(mock::listedCapabilities()) << "], used [" << mock::capabilityNames(mock::usedCapabilities())
		<< "], listed and never used [" << mock::capabilityNames(mock::listedCapabilities() & ~mock::usedCapabilities()) << "]\n";
	cout << (g_failures ? "FAILED" : "ok") << ": " << ran << " tests, " << g_checks << " checks, " << g_failures << " failures\n";
	return g_failures ? 1 : 0;
}
