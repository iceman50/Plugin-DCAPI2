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

#include "testing.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>

using std::string, std::to_string;
using std::vector;
using std::atomic, std::thread;
using std::cerr;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

using namespace mock;

namespace {

const uint64_t kT0 = 1800000000;      // a time, as the utc of a timer event
const uint64_t kDay = 86400;

struct Rel {
	string tag, name;
	bool draft = false, pre = false;
	string published = "2026-12-01T10:00:00Z";
	string url = "-";             // "-": the page of the release on GitHub; "": none
};

Rel R(const string& tag, const string& published = "2026-12-01T10:00:00Z", const string& name = "") {
	Rel r; r.tag = tag; r.published = published; r.name = name; return r;
}

string one(const Rel& r, const string& path) {
	const string url = r.url == "-" ? "https://github.com/" + path + "/releases/tag/" + r.tag : r.url;
	string s = "{\"tag_name\":\"" + r.tag + "\"";
	if(!r.name.empty()) s += ",\"name\":\"" + r.name + "\"";
	s += string(",\"draft\":") + (r.draft ? "true" : "false") + ",\"prerelease\":" + (r.pre ? "true" : "false");
	if(!r.published.empty()) s += ",\"published_at\":\"" + r.published + "\"";
	if(!url.empty()) s += ",\"html_url\":\"" + url + "\"";
	return s + "}";
}
string list(const vector<Rel>& rels, const string& path = "owner/repo") {
	string s = "[";
	for(size_t i = 0; i < rels.size(); ++i) s += (i ? "," : "") + one(rels[i], path);
	return s + "]";
}

bool urlOk(const string& url) {
	const string head = "https://api.github.com/repos/", tail = "/releases?per_page=10";
	if(url.size() <= head.size() + tail.size() || url.compare(0, head.size(), head) != 0 || url.compare(url.size() - tail.size(), tail.size(), tail) != 0) return false;
	const string mid = url.substr(head.size(), url.size() - head.size() - tail.size());
	const auto slash = mid.find('/');
	if(slash == string::npos || mid.find('/', slash + 1) != string::npos) return false;
	const auto owner = mid.substr(0, slash), name = mid.substr(slash + 1);
	if(owner.empty() || name.empty() || name == "." || name == "..") return false;
	for(const char c: owner) if(!isalnum(static_cast<unsigned char>(c)) && c != '-') return false;
	for(const char c: name) if(!isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '.' && c != '_') return false;
	return true;
}

struct World {
	Mock m;
	uint64_t now = kT0;
	explicit World(Options o = options("ReleaseWatcher", "ReleaseWatcher")) : m(std::move(o)) {
		string error;
		if(!m.load(error)) { cerr << "load failed: " << error << "\n"; exit(3); }
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); m.emitUiReady(); m.sync(); }
	void set(const string& key, const string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick(unsigned n = 1) { for(unsigned i = 0; i < n; ++i) m.emitTimerSecond(++now); m.sync(); }
	void jump(uint64_t seconds) { now += seconds; m.emitTimerSecond(now); m.sync(); }
	void ready() { tick(30); }                                                           // the quiet time after the start
	size_t calls() { return m.httpCalls.size(); }
	void answer(size_t index, const string& body) { m.completeHttp(m.httpCalls.at(index).id, 200, DCAPI2_OK, "", body); m.sync(); }
	void fail(size_t index, int status, const string& message = "") { m.completeHttp(m.httpCalls.at(index).id, status, DCAPI2_E_FAIL, message, ""); m.sync(); }
	void check() { CHECK(m.runCommand("/releases check")); m.sync(); jump(1); }          // ask, then let a second pass

	// All the lines of the tab (a restarted plugin opens a new one) and of the system log.
	vector<string> tab() {
		m.sync();
		vector<string> out;
		for(const auto& t: m.logTitles) if(t.second == "Releases") { auto it = m.logLines.find(t.first); if(it != m.logLines.end()) out.insert(out.end(), it->second.begin(), it->second.end()); }
		return out;
	}
	size_t count(const string& part) {
		size_t n = 0;
		for(const auto& l: tab()) if(l.find(part) != string::npos) ++n;
		for(const auto& l: m.systemLog) if(l.find(part) != string::npos) ++n;
		return n;
	}
	bool said(const string& part) { return count(part) > 0; }

	// The usual start: list a repository, let it look, answer with one release.
	void baseline(const string& repos = "owner/repo", const string& tag = "v1.0", const string& published = "2026-12-01T10:00:00Z") {
		set("repos", repos);
		ready();
		tick();
		CHECK(calls() >= 1);
		size_t index = calls() - 1;
		for(size_t n = 0; n < 5 && m.httpPending(m.httpCalls[index].id); ++n) {
			string path = m.httpCalls[index].url.substr(string("https://api.github.com/repos/").size());
			path = path.substr(0, path.find("/releases"));
			answer(index, list({ R(tag, published) }, path));
			if(calls() > index + 1) index = calls() - 1; else break;
		}
	}
};

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, string("Release Watcher"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	CHECK_EQ(w.m.granted(), w.m.manifestCaps());
	CHECK_EQ(w.m.manifestCaps(), uint64_t(DCAPI2_CAP_HTTP | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY));
	w.startOk();
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK(w.said("started, watching 0 repositories"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.m.subscriptions(), size_t(0));
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(it_does_nothing_until_a_repository_is_listed) {
	World w;
	w.startOk();
	w.ready();
	w.tick(100);
	w.jump(3 * kDay);
	w.jump(30 * kDay);
	CHECK_EQ(w.calls(), size_t(0));
	CHECK(w.m.runCommand("/releases check"));
	CHECK(w.said("No repositories are listed"));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(0));
	CHECK(w.m.runCommand("/releases"));
	CHECK(w.m.runCommand("/releases status"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(nothing_is_asked_in_the_quiet_time_after_the_start) {
	World w;
	w.startOk();
	w.set("repos", "owner/repo");
	w.tick(29);
	CHECK_EQ(w.calls(), size_t(0));
	w.tick(1);
	CHECK_EQ(w.calls(), size_t(0));
	w.tick(1);
	CHECK_EQ(w.calls(), size_t(1));
	w.m.stop();
}

TEST(the_first_look_only_remembers) {
	World w;
	w.startOk();
	w.set("repos", "owner/repo");
	w.ready();
	w.tick();
	CHECK_EQ(w.calls(), size_t(1));
	CHECK_EQ(w.m.httpCalls[0].url, string("https://api.github.com/repos/owner/repo/releases?per_page=10"));
	CHECK_EQ(w.m.httpCalls[0].maxBytes, uint64_t(2 * 1024 * 1024));
	CHECK(w.m.httpCalls[0].savePath.empty());
	w.answer(0, list({ R("v1.0") }));
	CHECK(w.m.notices.empty());
	CHECK(w.said("Watching owner/repo: the latest release is v1.0"));
	CHECK(w.said("Checked 1 repository."));
	CHECK_EQ(w.m.configText("seen"), string("owner/repo\tv1.0\t2026-12-01T10:00:00Z\n"));
	CHECK_EQ(w.m.configText("last_check"), to_string(w.now));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_new_release_is_announced_once) {
	World w;
	w.startOk();
	w.baseline();
	w.jump(kDay - 1);
	CHECK_EQ(w.calls(), size_t(1));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, list({ R("v1.1", "2026-12-10T10:00:00Z", "The big one"), R("v1.0") }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, string("New release"));
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v1.1"));
	CHECK(w.said("New release of owner/repo: v1.1 (The big one)  https://github.com/owner/repo/releases/tag/v1.1"));
	CHECK_EQ(w.m.configText("seen"), string("owner/repo\tv1.1\t2026-12-10T10:00:00Z\n"));
	// Seen again: not again.
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(3));
	w.answer(2, list({ R("v1.1", "2026-12-10T10:00:00Z", "The big one"), R("v1.0") }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.count("New release of"), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_interval_is_kept) {
	World w;
	w.startOk();
	w.set("interval_hours", "1");
	w.baseline();
	w.jump(3599);
	CHECK_EQ(w.calls(), size_t(1));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, list({ R("v1.0") }));
	w.jump(3599);
	CHECK_EQ(w.calls(), size_t(2));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(3));
	// The settings page keeps the interval inside its range; what is stored is read with care all the same.
	CHECK_EQ(w.m.userSetting("interval_hours", "0"), DCAPI2_E_ARG);
	CHECK_EQ(w.m.userSetting("interval_hours", "169"), DCAPI2_E_ARG);
	w.m.stop();
}

TEST(an_older_release_on_top_is_not_news) {
	World w;
	w.startOk();
	w.baseline("owner/repo", "v1.1", "2026-12-10T10:00:00Z");
	w.jump(kDay);
	// The newest release was taken back: an older one is on top now.
	w.answer(1, list({ R("v1.0", "2026-12-01T10:00:00Z") }));
	CHECK(w.m.notices.empty());
	CHECK(w.m.runCommand("/releases status"));
	CHECK(w.said("owner/repo: latest v1.1, published 2026-12-10T10:00:00Z"));
	w.m.stop();
}

TEST(without_times_a_different_tag_counts) {
	World w;
	w.startOk();
	w.set("repos", "owner/repo");
	w.ready();
	w.tick();
	Rel a = R("a1", ""); a.url = "";
	w.answer(0, list({ a }));
	w.jump(kDay);
	Rel b = R("a2", ""); b.url = "";
	w.answer(1, list({ b }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK(w.said("New release of owner/repo: a2"));
	CHECK(!w.said("https://"));
	CHECK_EQ(w.m.configText("seen"), string("owner/repo\ta2\t\n"));
	w.m.stop();
}

TEST(a_project_without_releases_gets_its_first_one_told) {
	World w;
	w.startOk();
	w.set("repos", "owner/repo");
	w.ready();
	w.tick();
	w.answer(0, "[]");
	CHECK(w.said("owner/repo: it has no release yet"));
	CHECK(w.m.notices.empty());
	w.jump(kDay);
	w.answer(1, list({ R("v0.1", "2026-12-20T10:00:00Z") }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v0.1"));
	w.m.stop();
}

TEST(drafts_never_and_prereleases_when_wanted) {
	World w;
	w.startOk();
	Rel draft = R("v3.0", "2026-12-20T10:00:00Z"); draft.draft = true;
	Rel pre = R("v2.0-rc1", "2026-12-15T10:00:00Z"); pre.pre = true;
	const auto body = list({ draft, pre, R("v1.9", "2026-12-01T10:00:00Z") });
	w.set("repos", "owner/repo");
	w.ready();
	w.tick();
	w.answer(0, body);
	CHECK(w.said("the latest release is v1.9"));
	// Pre-releases are not wanted: the same answer is nothing new.
	w.jump(kDay);
	w.answer(1, body);
	CHECK(w.m.notices.empty());
	// Now they are: the draft is still skipped.
	w.set("prereleases", "1");
	w.check();
	CHECK_EQ(w.calls(), size_t(3));
	w.answer(2, body);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v2.0-rc1"));
	CHECK(!w.said("v3.0"));
	w.m.stop();
}

TEST(a_list_of_repositories_is_read_with_care) {
	World w;
	w.startOk();
	// bad ones, a duplicate (the case does not matter on GitHub), and more than five
	w.set("repos", "a/b/c;owner/..;owner/.;-x/y;ok-1/Good.repo_2;ow ner/x;x/y z;Own/Repo;own/repo;a/b;c/d;e/f;g/h;;  ");
	w.ready();
	w.tick();
	CHECK(w.said("entries of the repository list are not used"));
	vector<string> asked;
	for(int i = 0; i < 5; ++i) {
		if(w.calls() <= static_cast<size_t>(i)) break;
		asked.push_back(w.m.httpCalls[i].url);
		w.answer(i, "[]");
	}
	CHECK_EQ(w.calls(), size_t(5));
	CHECK_EQ(asked.size(), size_t(5));
	const vector<string> want = { "ok-1/Good.repo_2", "Own/Repo", "a/b", "c/d", "e/f" };
	for(size_t i = 0; i < asked.size() && i < want.size(); ++i) CHECK_EQ(asked[i], "https://api.github.com/repos/" + want[i] + "/releases?per_page=10");
	for(const auto& call: w.m.httpCalls) CHECK(urlOk(call.url));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(hostile_names_never_reach_a_request) {
	const vector<string> bad = {
		"a/b/c", "owner/..", "owner/.", "../x", "./x", "-x/y", "x y/z", "x/y z", "x/y?z=1", "x/y#z", "x/y%2e", "x/%2e%2e", "x/y\\z", "x/y@z", "x@y/z",
		"x:y/z", "x/y:z", "https://x/y", "//x/y", "/x/y", "x/", "/y", "x", "", "ünï/repo", "x/rëpo", "x_y/z", string(40, 'a') + "/b",
		"a/" + string(101, 'b'), "x/y\tz", "a/b\x01", "a/b\r\nHost: evil.example", "a/b/../c", "a//b", "a/b/", "a/b/c ; d",
	};
	World w;
	w.startOk();
	w.ready();
	for(const auto& repo: bad) {
		// A list is text of the user's: what is not valid text the host refuses before the plugin sees it.
		if(w.m.userSetting("repos", repo) != DCAPI2_OK) continue;
		w.m.sync();
		w.jump(kDay);
		CHECK_EQ(w.calls(), size_t(0));
	}
	// The very long and the very many.
	string many;
	for(int i = 0; i < 2000; ++i) many += "o" + to_string(i) + "/r;";
	w.set("repos", many);
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(1));
	for(const auto& call: w.m.httpCalls) CHECK(urlOk(call.url));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(requests_go_one_after_the_other_in_order) {
	World w;
	w.startOk();
	w.set("repos", "a/a;b/b;c/c");
	w.ready();
	w.tick();
	CHECK_EQ(w.calls(), size_t(1));
	w.tick(20);
	CHECK_EQ(w.calls(), size_t(1));
	w.answer(0, "[]");
	CHECK_EQ(w.calls(), size_t(2));
	w.tick(5);
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, "[]");
	CHECK_EQ(w.calls(), size_t(3));
	CHECK(!w.said("Checked"));
	w.answer(2, "[]");
	CHECK_EQ(w.calls(), size_t(3));
	CHECK(w.said("Checked 3 repositories."));
	CHECK_EQ(w.m.httpCalls[0].url, string("https://api.github.com/repos/a/a/releases?per_page=10"));
	CHECK_EQ(w.m.httpCalls[1].url, string("https://api.github.com/repos/b/b/releases?per_page=10"));
	CHECK_EQ(w.m.httpCalls[2].url, string("https://api.github.com/repos/c/c/releases?per_page=10"));
	// While a check runs, asking for another says so.
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(4));
	CHECK(w.m.runCommand("/releases check"));
	CHECK(w.said("A check is already running."));
	w.answer(3, "[]"); w.answer(4, "[]"); w.answer(5, "[]");
	w.tick(3);
	CHECK_EQ(w.calls(), size_t(6));
	w.m.stop();
}

TEST(a_repository_that_is_not_found_is_reported_and_the_rest_goes_on) {
	World w;
	w.startOk();
	w.set("repos", "gone/gone;fine/fine");
	w.ready();
	w.tick();
	w.fail(0, 404, "Not Found");
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, list({ R("v1") }, "fine/fine"));
	CHECK(w.said("gone/gone: not found"));
	CHECK(w.said("Watching fine/fine: the latest release is v1"));
	CHECK(w.said("Checked 2 repositories."));
	CHECK_EQ(w.m.configText("seen"), string("fine/fine\tv1\t2026-12-01T10:00:00Z\n"));
	// It is a finished check: the next is an interval away.
	w.jump(kDay - 1);
	CHECK_EQ(w.calls(), size_t(2));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(3));
	w.m.stop();
}

TEST(other_errors_of_a_server_are_reported_and_the_rest_goes_on) {
	World w;
	w.startOk();
	w.set("repos", "a/a;b/b");
	w.ready();
	w.tick();
	w.fail(0, 500, "Internal Server Error");
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, "[]");
	CHECK(w.said("a/a: GitHub answered with status 500"));
	CHECK(w.said("Checked 2 repositories."));
	w.m.stop();
}

TEST(being_limited_stops_the_round_and_waits_an_hour) {
	for(const int status: { 403, 429 }) {
		World w;
		w.startOk();
		w.set("repos", "a/a;b/b");
		w.ready();
		w.tick();
		w.fail(0, status, "API rate limit exceeded");
		CHECK(w.said("GitHub is limiting the requests (status " + to_string(status) + ")"));
		CHECK(w.said("Checked 1 repository; stopped early."));
		CHECK_EQ(w.calls(), size_t(1));
		// Asking again is told to wait, and nothing is queued for later.
		CHECK(w.m.runCommand("/releases check"));
		CHECK(w.said("GitHub asked for a pause"));
		w.jump(3599);
		CHECK_EQ(w.calls(), size_t(1));
		w.jump(1);
		CHECK_EQ(w.calls(), size_t(2));       // the check that was not finished, once, and not twice
		w.tick(5);
		CHECK_EQ(w.calls(), size_t(2));
		w.m.stop();
	}
}

TEST(no_answer_stops_the_round_and_waits_a_little) {
	World w;
	w.startOk();
	w.set("repos", "a/a;b/b");
	w.ready();
	w.tick();
	w.fail(0, 0, "connection refused");
	CHECK(w.said("a/a: no answer (connection refused)"));
	CHECK_EQ(w.calls(), size_t(1));
	w.jump(899);
	CHECK_EQ(w.calls(), size_t(1));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, "[]");
	w.answer(2, "[]");
	CHECK(w.said("Checked 2 repositories."));
	w.m.stop();
}

TEST(asking_for_a_check_does_not_wait_for_a_network_that_was_down) {
	World w;
	w.startOk();
	w.set("repos", "a/a");
	w.ready();
	w.tick();
	w.fail(0, 0, "no route to host");
	w.jump(10);
	CHECK_EQ(w.calls(), size_t(1));
	w.check();
	CHECK_EQ(w.calls(), size_t(2));
	w.m.stop();
}

TEST(answers_that_cannot_be_used_are_reported_and_harmless) {
	World w;
	w.startOk();
	w.baseline("owner/repo", "v1.0");
	string wide = "[";
	for(int i = 0; i < 600000; ++i) wide += "{},";
	wide += "{}]";
	const vector<string> bodies = {
		"", "x", "not json at all", "{}", "null", "true", "\"v9.9\"", "42", "[1,2,3]", "[null,[],\"x\"]", "[{}]", "[{\"tag_name\":5}]", "[{\"tag_name\":null}]",
		"[{\"tag_name\":[\"v9\"]}]", "[{\"tag_name\":\"\"}]", "[{\"tag_name\":\"" + string(101, 'x') + "\"}]", "[{\"tag_name\":\"v\xff\xfe\"}]",
		"[{\"tag_name\":\"v9\",\"draft\":\"yes\",\"prerelease\":1}]x", "[{\"tag_name\":\"v9\"", "[{\"tag_name\":\"v9\"},", string(5000, '[') + string(5000, ']'),
		string(100000, '['), "[" + string(300000, ' ') + "]", wide, string("[{\"tag_name\":\"v9\0x\"}]", 22), "\xef\xbb\xbf[]",
	};
	size_t n = 0;
	for(const auto& body: bodies) {
		++n;
		const auto before = w.calls();
		w.check();
		CHECK_EQ(w.calls(), before + 1);
		w.answer(before, body);
		CHECK_EQ(w.m.httpPending(w.m.httpCalls[before].id), false);
		// None of it is news, and the plugin carries on.
		const bool news = !w.m.notices.empty();
		if(news) cerr << "unexpected notification for body " << n << ": " << w.m.notices.back().text << "\n";
		CHECK(!news);
	}
	CHECK(w.said("could not be read"));
	CHECK(w.said("is not a list of releases"));
	// Still itself afterward.
	w.check();
	w.answer(w.calls() - 1, list({ R("v1.1", "2026-12-12T10:00:00Z") }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v1.1"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_page_that_is_not_on_github_is_not_shown) {
	World w;
	w.startOk();
	w.baseline("owner/repo", "v0", "2026-12-01T10:00:00Z");
	const vector<string> urls = {
		"https://evil.example/x", "http://github.com/x", "javascript:alert(1)", "https://github.com.evil.example/x", "https://github.com@evil.example/x",
		"https://github.com/a b", "https://github.com/\\\"x", "https://github.com/\\u0001", "https://github.com/\\u007f", "https://github.com/a\\\\b", "https://github.com/<b>",
		"ftp://github.com/x", "//github.com/x", " https://github.com/x", "https://github.com/" + string(700, 'a'), "", "-1",
	};
	int version = 0;
	for(const auto& url: urls) {
		++version;
		const string tag = "v" + to_string(version);
		Rel r = R(tag, "2026-12-" + string(version + 1 < 10 ? "0" : "") + to_string(version + 1) + "T10:00:00Z");
		r.url = url;
		w.check();
		w.answer(w.calls() - 1, list({ r }));
		bool found = false;
		for(const auto& l: w.tab()) if(l.find("New release of owner/repo: " + tag) != string::npos) {
			found = true;
			CHECK(l.find("evil") == string::npos);
			CHECK(l.find("javascript") == string::npos);
			CHECK(l.find("https://") == string::npos);
			CHECK(l.find("ftp:") == string::npos);
			CHECK(l.find("<b>") == string::npos);
		}
		CHECK(found);
		w.jump(1);
	}
	// And the right one, written in capitals, is the one that is shown.
	Rel good = R("v100", "2026-12-30T10:00:00Z");
	good.url = "HTTPS://GITHUB.COM/owner/repo/releases/tag/v100";
	w.check();
	w.answer(w.calls() - 1, list({ good }));
	CHECK(w.said("New release of owner/repo: v100  HTTPS://GITHUB.COM/owner/repo/releases/tag/v100"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(text_from_the_network_is_cleaned) {
	World w;
	w.startOk();
	w.baseline("owner/repo", "v0");
	Rel r = R("v1\\u0001\\n\\t2\\u007f\\u202e", "2026-12-12T10:00:00Z", "name\\nwith\\r\\nlines\\u0000and\\u001bescape");
	w.check();
	w.answer(w.calls() - 1, list({ r }));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	for(const auto& l: w.tab()) for(const unsigned char c: l) CHECK(c >= 0x20 && c != 0x7f);
	for(const auto& n: w.m.notices) for(const unsigned char c: n.text + n.title) CHECK(c >= 0x20 && c != 0x7f);
	const auto seen = w.m.configText("seen");
	CHECK_EQ(std::count(seen.begin(), seen.end(), '\n'), 1);
	CHECK_EQ(std::count(seen.begin(), seen.end(), '\t'), 2);
	// A tag of exactly 100 bytes is fine, one more is skipped for the release below it.
	w.jump(kDay);
	w.answer(w.calls() - 1, list({ R(string(101, 'x'), "2026-12-14T10:00:00Z"), R(string(100, 'y'), "2026-12-13T10:00:00Z") }));
	CHECK(w.said("owner/repo: " + string(100, 'y')));
	CHECK(!w.said(string(101, 'x')));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(many_news_make_one_notification) {
	World w;
	w.startOk();
	const vector<string> repos = { "a/a", "b/b", "c/c", "d/d", "e/e" };
	w.set("repos", "a/a;b/b;c/c;d/d;e/e");
	w.ready();
	w.tick();
	for(size_t i = 0; i < repos.size(); ++i) w.answer(i, list({ R("v1") }, repos[i]));
	CHECK(w.m.notices.empty());
	w.jump(kDay);
	for(size_t i = 0; i < repos.size(); ++i) w.answer(5 + i, list({ R("v2", "2026-12-10T10:00:00Z") }, repos[i]));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, string("5 new releases"));
	CHECK_EQ(w.m.notices[0].text, string("a/a v2; b/b v2; c/c v2 and 2 more"));
	CHECK_EQ(w.count("New release of"), size_t(5));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_notification_can_be_switched_off) {
	World w;
	w.startOk();
	w.set("notify", "0");
	w.baseline();
	w.jump(kDay);
	w.answer(1, list({ R("v1.1", "2026-12-10T10:00:00Z") }));
	CHECK(w.m.notices.empty());
	CHECK(w.said("New release of owner/repo: v1.1"));
	w.m.stop();
}

TEST(adding_a_repository_looks_at_once_and_a_removed_one_is_forgotten) {
	World w;
	w.startOk();
	w.baseline("a/a", "v1");
	w.set("repos", "a/a;b/b");
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(2));       // not an interval later: now
	w.answer(1, list({ R("v1") }, "a/a"));
	CHECK_EQ(w.calls(), size_t(3));
	w.answer(2, list({ R("v7") }, "b/b"));
	CHECK(w.m.notices.empty());           // a/a is as it was, b/b is only remembered
	CHECK(w.said("Watching b/b: the latest release is v7"));
	CHECK_EQ(w.m.configText("seen"), string("a/a\tv1\t2026-12-01T10:00:00Z\nb/b\tv7\t2026-12-01T10:00:00Z\n"));
	w.set("repos", "b/b");
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(4));
	w.answer(3, list({ R("v7") }, "b/b"));
	CHECK_EQ(w.m.configText("seen"), string("b/b\tv7\t2026-12-01T10:00:00Z\n"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_list_changed_during_a_check_is_looked_at_after_it) {
	World w;
	w.startOk();
	w.set("repos", "a/a");
	w.ready();
	w.tick();
	CHECK_EQ(w.calls(), size_t(1));
	w.set("repos", "a/a;b/b");           // the check that is on its way knows only a/a
	w.answer(0, "[]");
	CHECK_EQ(w.calls(), size_t(1));
	w.tick();
	CHECK_EQ(w.calls(), size_t(2));      // the new list, from its first
	CHECK_EQ(w.m.httpCalls[1].url, string("https://api.github.com/repos/a/a/releases?per_page=10"));
	w.answer(1, "[]");
	CHECK_EQ(w.calls(), size_t(3));
	w.m.stop();
}

TEST(what_was_seen_survives_a_restart) {
	World w;
	w.startOk();
	w.baseline();
	w.m.stop();
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.ready();
		w.jump(3600);
		CHECK_EQ(w.calls(), size_t(1));                // an interval has not passed
		w.m.stop();
	}
	w.startOk();
	w.ready();
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(2));
	w.answer(1, list({ R("v1.1", "2026-12-10T10:00:00Z") }));
	CHECK_EQ(w.m.notices.size(), size_t(1));         // news, not a first look
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v1.1"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(a_clock_that_was_wrong_does_not_keep_it_from_looking) {
	World w;
	w.m.setConfigRaw("repos", "owner/repo", 's');
	w.m.setConfigRaw("seen", "owner/repo\tv1.0\t2026-12-01T10:00:00Z\n", 's');
	w.m.setConfigRaw("last_check", to_string(kT0 + 10ull * 365 * kDay), 'i');       // ten years from now
	w.startOk();
	w.ready();
	w.tick();
	CHECK_EQ(w.calls(), size_t(1));
	w.answer(0, list({ R("v1.0") }));
	CHECK_EQ(w.m.configText("last_check"), to_string(w.now));                       // and it is the right time again
	w.m.stop();
}

TEST(stored_values_that_are_damaged_are_read_with_care) {
	World w;
	w.m.setConfigRaw("repos", "owner/repo;owner/repo2", 's');
	w.m.setConfigRaw("seen", "garbage\n\t\t\n../x\tv1\t\nowner/repo\t" + string(500, 'x') + "\t2026-12-01T10:00:00Z\nowner/repo2\tv5\tzzzzzzzzzzzzzzzzzzzz\n\n\n"
		"a\tb\tc\td\n" + string(100000, 'q'), 's');
	w.m.setConfigRaw("last_check", "not a number", 's');
	w.startOk();
	CHECK(w.m.runCommand("/releases status"));
	CHECK(w.said("owner/repo: latest " + string(97, 'x') + "\xE2\x80\xA6, published 2026-12-01T10:00:00Z"));
	CHECK(w.said("owner/repo2: latest v5"));
	CHECK(!w.said("published zzzz"));
	CHECK(!w.said("../x"));
	// A time that is not a time is no time: the release is told, as when there was none.
	w.ready();
	w.tick();
	CHECK_EQ(w.calls(), size_t(1));
	w.answer(0, list({ R("v1", "2026-12-02T10:00:00Z") }));
	w.answer(1, list({ R("v6", "2026-12-02T10:00:00Z") }, "owner/repo2"));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].text, string("owner/repo v1; owner/repo2 v6"));
	// The one thing the plugin could not know: a stored number that was written as text.
	for(const auto& c: w.m.statusLog) CHECK(c.fn == "cfg_get_i64" && c.status == DCAPI2_E_TYPE);
	w.m.stop();
}

TEST(a_check_that_never_ends_is_given_up) {
	World w;
	w.startOk();
	w.baseline("a/a;b/b", "v1");
	w.jump(kDay);
	CHECK_EQ(w.calls(), size_t(3));
	w.answer(2, list({ R("v2", "2026-12-10T10:00:00Z") }, "a/a"));       // the first is told of; the second never comes
	CHECK_EQ(w.calls(), size_t(4));
	const auto stuck = w.m.httpCalls[3].id;
	w.jump(900);
	CHECK(w.m.httpPending(stuck));
	CHECK(w.m.notices.empty());
	w.jump(1);
	CHECK(!w.m.httpPending(stuck));                                      // given back to the host
	CHECK(w.said("a check took too long"));
	CHECK_EQ(w.m.notices.size(), size_t(1));                             // what was found is not lost
	CHECK_EQ(w.m.notices[0].text, string("a/a v2"));
	CHECK_EQ(w.m.configText("seen"), string("a/a\tv2\t2026-12-10T10:00:00Z\nb/b\tv1\t2026-12-01T10:00:00Z\n"));
	w.jump(899);
	CHECK_EQ(w.calls(), size_t(4));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(5));                                      // and it tries again
	w.m.stop();
	CHECK_NO_MISTAKES(w.m);
}

TEST(without_the_network_it_says_so_once) {
	auto o = options("ReleaseWatcher", "ReleaseWatcher");
	o.deny = { "http" };
	World w(std::move(o));
	w.startOk();
	w.set("repos", "owner/repo");
	w.ready();
	w.tick();
	CHECK_EQ(w.count("was not allowed to this plugin"), size_t(1));
	w.jump(kDay);
	w.jump(kDay);
	w.tick(50);
	CHECK(w.m.runCommand("/releases check"));
	w.jump(1);
	CHECK_EQ(w.count("was not allowed to this plugin"), size_t(2));       // once more: the answer to the command
	CHECK_EQ(w.calls(), size_t(0));
	w.m.stop();
}

TEST(stopping_with_a_request_on_its_way) {
	World w;
	w.startOk();
	for(int round = 0; round < 3; ++round) {
		w.set("repos", round == 1 ? "a/a;b/b" : "owner/repo");
		w.ready();
		w.tick();
		const auto index = w.calls() - 1;
		const auto id = w.m.httpCalls[index].id;
		CHECK(w.m.httpPending(id));
		w.m.stop();
		CHECK(!w.m.httpPending(id));
		CHECK_STOPPED_CLEANLY(w.m);
		w.startOk();
	}
	w.m.stop();
	CHECK_NO_MISTAKES(w.m);
}

TEST(the_command) {
	World w;
	w.startOk();
	CHECK(w.m.runCommand("/releases bogus"));
	CHECK(w.said("Usage: /releases check | status"));
	w.baseline();
	CHECK(w.m.runCommand("/releases"));
	CHECK(w.said("owner/repo: latest v1.0, published 2026-12-01T10:00:00Z"));
	CHECK(w.m.runCommand("/releases   CHECK  "));
	CHECK(w.said("Checking now."));
	w.jump(1);
	CHECK_EQ(w.calls(), size_t(2));
	CHECK(w.m.runCommand("/releases check"));
	CHECK(w.said("A check is already running."));
	w.m.stop();
}

TEST(in_the_daemon_everything_goes_to_the_system_log) {
	auto o = options("ReleaseWatcher", "ReleaseWatcher");
	o.ui = false;
	World w(std::move(o));
	w.startOk();
	w.baseline();
	w.jump(kDay);
	w.answer(1, list({ R("v1.1", "2026-12-10T10:00:00Z") }));
	w.fail(0, 404);       // (a request that is long done: nothing happens)
	bool watching = false, news = false;
	for(const auto& l: w.m.systemLog) {
		if(l.find("Watching owner/repo: the latest release is v1.0") != string::npos) watching = true;
		if(l.find("New release of owner/repo: v1.1") != string::npos) news = true;
	}
	CHECK(watching);
	CHECK(news);
	CHECK_EQ(w.m.openLogs(), size_t(0));
	CHECK(w.m.notices.empty());               // (there is no interface to show one in)
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(commands_and_settings_while_the_clock_runs) {
	World w;
	w.startOk();
	w.set("repos", "a/a;b/b;c/c");
	w.ready();
	atomic<bool> stop { false };
	thread ui([&] {
		for(int i = 0; i < 400 && !stop; ++i) {
			w.m.runCommand(i % 3 ? "/releases status" : "/releases check");
			this_thread::sleep_for(chrono::microseconds(200));
		}
	});
	thread settings([&] {
		const char* lists[] = { "a/a;b/b;c/c", "a/a", "d/d;e/e", "", "a/a;b/b" };
		for(int i = 0; i < 200 && !stop; ++i) {
			w.m.userSetting("repos", lists[i % 5]);
			w.m.userSetting("prereleases", i % 2 ? "1" : "0");
			this_thread::sleep_for(chrono::microseconds(300));
		}
	});
	size_t answered = 0;
	for(int i = 0; i < 300; ++i) {
		w.now += 3600;
		w.m.emitTimerSecond(w.now);
		w.m.sync();
		for(; answered < w.m.httpCalls.size(); ++answered) {
			const auto& url = w.m.httpCalls[answered].url;
			string path = url.substr(string("https://api.github.com/repos/").size());
			path = path.substr(0, path.find("/releases"));
			w.m.completeHttp(w.m.httpCalls[answered].id, 200, DCAPI2_OK, "", list({ R("v" + to_string(i), "2026-12-01T10:00:00Z") }, path));
		}
	}
	stop = true;
	ui.join();
	settings.join();
	w.m.sync();
	CHECK(w.calls() > 10);
	for(const auto& call: w.m.httpCalls) CHECK(urlOk(call.url));
	{
		// At a speed no person has, the host's rate limit refuses some of the lines for the log: its job, not the plugin's mistake.
		auto& log = w.m.statusLog;
		log.erase(std::remove_if(log.begin(), log.end(), [](const auto& c) { return c.fn == "log_append" && c.status == DCAPI2_E_LIMIT; }), log.end());
	}
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(it_can_be_stopped_and_started_again) {
	World w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.m.sync();
		w.m.stop();
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }
