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

/**
 * Chat Highlighter: makes the things you care about in chat easy to see, and a few useful things clickable.
 *
 *  - your names: your nick on the hub the message is in, and any other names you list, in bold and a colour;
 *  - your keywords, in a colour;
 *  - a bare root hash (TTH) that somebody pasted becomes a magnet link;
 *  - "#123" becomes a link to that issue or ticket, for a tracker address you give;
 *  - ":fire:" and a few dozen other shortcodes become the emoji (off until you ask).
 *
 * What it shows of the API:
 *
 *  - the decorate interceptor (DCAPI2_EV_CHAT_DECORATE, chat.intercept): the plugin is shown a message that is about to be
 *    displayed and adds styles, links and replacements to byte ranges of it. It changes nothing that is sent, stored or
 *    logged, and it never drops a message; the answer of the callback is ignored by the host, so it always says PASS;
 *  - that an interceptor runs on whichever thread made the message and must be quick: it does no host call and takes no
 *    lock for longer than a pointer copy. What it needs (the settings, and your nick on each hub) is kept ready by observers;
 *  - how to treat what a stranger wrote: text is searched, never executed; the search is linear (no regular expressions);
 *    a message is read only as far as 16 KiB; the number of marks on a message is bounded; a link is built from a
 *    validated template and validated pieces only.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr size_t kMaxNames = 16;
constexpr size_t kMaxKeywords = 32;
constexpr size_t kMaxPatternBytes = 48;
constexpr size_t kMaxScanBytes = 16 * 1024;     // a message is read this far; a longer one is decorated in its first part only
constexpr size_t kMaxCandidates = 256;          // what is found in a message before the best are chosen
constexpr size_t kMaxMarks = 64;                // what is applied to one message (at most two calls each, of the 512 all plugins share)
constexpr size_t kMaxHubs = 64;
constexpr size_t kMaxTemplateBytes = 200;
constexpr uint32_t kNoColor = 0xFFFFFFFFu;

struct NamedColor { const char* name; uint32_t rgb; };
// Middle strengths, readable on a light and on a dark background.
constexpr NamedColor kColors[] = {
	{ "orange", 0xE07000 }, { "red", 0xD83030 }, { "green", 0x2E9E2E },
	{ "blue", 0x3070E0 }, { "magenta", 0xB030B0 }, { "teal", 0x00909A },
};

uint32_t colorByName(std::string_view name, uint32_t fallback) {
	if(name == "none") return kNoColor;
	for(const auto& color: kColors) if(name == color.name) return color.rgb;
	return fallback;
}

struct Emoji { const char* name; const char* text; };
constexpr Emoji kEmoji[] = {
	{ "smile", "\xF0\x9F\x98\x84" }, { "grin", "\xF0\x9F\x98\x80" }, { "wink", "\xF0\x9F\x98\x89" }, { "joy", "\xF0\x9F\x98\x82" },
	{ "cry", "\xF0\x9F\x98\xA2" }, { "sob", "\xF0\x9F\x98\xAD" }, { "cool", "\xF0\x9F\x98\x8E" }, { "thinking", "\xF0\x9F\xA4\x94" },
	{ "heart", "\xE2\x9D\xA4" }, { "thumbsup", "\xF0\x9F\x91\x8D" }, { "+1", "\xF0\x9F\x91\x8D" }, { "thumbsdown", "\xF0\x9F\x91\x8E" },
	{ "-1", "\xF0\x9F\x91\x8E" }, { "clap", "\xF0\x9F\x91\x8F" }, { "wave", "\xF0\x9F\x91\x8B" }, { "pray", "\xF0\x9F\x99\x8F" },
	{ "tada", "\xF0\x9F\x8E\x89" }, { "fire", "\xF0\x9F\x94\xA5" }, { "rocket", "\xF0\x9F\x9A\x80" }, { "eyes", "\xF0\x9F\x91\x80" },
	{ "bulb", "\xF0\x9F\x92\xA1" }, { "warning", "\xE2\x9A\xA0" }, { "check", "\xE2\x9C\x85" }, { "x", "\xE2\x9D\x8C" },
	{ "star", "\xE2\xAD\x90" }, { "beer", "\xF0\x9F\x8D\xBA" }, { "coffee", "\xE2\x98\x95" }, { "bug", "\xF0\x9F\x90\x9B" },
	{ "100", "\xF0\x9F\x92\xAF" }, { "skull", "\xF0\x9F\x92\x80" },
};

const char* emojiByName(std::string_view name) {
	for(const auto& emoji: kEmoji) if(name == emoji.name) return emoji.text;
	return nullptr;
}

/**
 * The address a "#123" leads to: a template that has to be https, to look like an address and to hold one "{}" for the number.
 * Returns false (and leaves the pieces empty) for anything else, so a typing mistake turns the feature off and does not make a bad link.
 */
bool parseIssueTemplate(std::string_view text, std::string& prefix, std::string& suffix) {
	prefix.clear();
	suffix.clear();
	text = dcx::trim(text);
	if(text.empty() || text.size() > kMaxTemplateBytes) return false;
	constexpr std::string_view scheme = "https://";
	if(text.size() <= scheme.size() || !dcx::iequals(text.substr(0, scheme.size()), scheme)) return false;
	if(!((text[scheme.size()] >= '0' && text[scheme.size()] <= '9') || (text[scheme.size()] >= 'a' && text[scheme.size()] <= 'z') ||
		(text[scheme.size()] >= 'A' && text[scheme.size()] <= 'Z'))) return false;
	for(const char c: text) {
		const auto u = static_cast<unsigned char>(c);
		if(u <= 0x20 || u >= 0x7F || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '`') return false;
	}
	const auto marker = text.find("{}");
	if(marker == std::string_view::npos || text.find("{}", marker + 2) != std::string_view::npos) return false;
	const auto head = text.substr(0, marker), tail = text.substr(marker + 2);
	if(head.find_first_of("{}") != std::string_view::npos || tail.find_first_of("{}") != std::string_view::npos) return false;
	// No "user@" in front of the host: the address a reader sees must be the one they go to.
	const auto slash = head.find('/', scheme.size());
	if(head.substr(0, slash == std::string_view::npos ? head.size() : slash).find('@') != std::string_view::npos) return false;
	if(slash == std::string_view::npos) return false;     // the number goes after the host, in the path or the query
	prefix.assign(head);
	suffix.assign(tail);
	return true;
}

/** What the settings come to: read once, used by any number of threads. */
struct Config {
	std::vector<dcx::Needle> names, keywords;
	uint32_t mentionColor = 0xE07000, keywordColor = 0x00909A;
	bool ownNick = true, tthLinks = true, emoji = false;
	std::string issuePrefix, issueSuffix;     // empty prefix: "#123" is left alone
};

enum class Kind { Link, Emoji, Mention, Keyword };      // in the order that decides who wins where two marks meet

struct Mark {
	size_t start = 0, end = 0;
	Kind kind = Kind::Keyword;
	std::string text;                                      // the address of a link, the emoji of a replacement
};

constexpr std::string_view kUrlDelimiters = " \t\r\n<>\"";   // the characters that end a link, as the program itself reads them

/** Is the word around `position` an address, a magnet link or a web address? The program links those itself, so they are left alone. */
bool insideAddress(std::string_view text, size_t position) {
	const size_t before = position == 0 ? std::string_view::npos : text.find_last_of(kUrlDelimiters, position - 1);
	const size_t start = before == std::string_view::npos ? 0 : before + 1;
	size_t end = text.find_first_of(kUrlDelimiters, position);
	if(end == std::string_view::npos) end = text.size();
	const std::string token = dcx::to_lower(text.substr(start, end - start));
	return token.find("://") != std::string::npos || token.find("magnet:") != std::string::npos ||
		token.find("mailto:") != std::string::npos || token.find("www.") != std::string::npos;
}

/** A root hash is 192 bits, written in 39 base32 characters: the last of them holds two bits, so it can only be one of four. */
bool plausibleTth(std::string_view word) {
	if(!dcx::is_base32_id(word)) return false;
	const char last = word.back();
	return last == 'A' || last == 'I' || last == 'Q' || last == 'Y';
}

class ChatHighlighter : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		host_ = &host;
		readSettings();

		// Your nick on each hub, for the "mentions you" mark. The interceptor cannot ask the host (it runs inside the program's
		// own chat code), so observers keep the answers ready.
		const bool knowsHubs = ownNicks_.start(host);

		config_ = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});

		dcapi2_status status = DCAPI2_OK;
		decorate_ = host.intercept<dcapi2_decorate_event>(DCAPI2_EV_CHAT_DECORATE,
			[this](const dcapi2_decorate_event& message, dcapi2_intercept_ctx& ctx) { return decorate(message, ctx); }, &status);
		if(!decorate_) {
			host.error(std::string("cannot decorate chat: ") + dcapi2::status_name(status));
			return status == DCAPI2_OK ? DCAPI2_E_FAIL : status;
		}
		if(!knowsHubs) host.info("hub.read was not granted: your nick on a hub is not highlighted, the names you list still are");
		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		decorate_.reset();
		ownNicks_.stop();
		config_.reset();
	}

private:
	// ---- settings (any thread that asks gets the set that was complete when it asked) --------------------------

	void readSettings() {
		auto config = dcx::share<Config>();
		config->names = dcx::parse_needles(host_->get_string("names").value_or(""), ';', kMaxNames, kMaxPatternBytes);
		// Names are looked for as whole words however they were typed: "Bo" must not light up "Bob".
		for(auto& name: config->names) if(!name.whole_word()) name = dcx::Needle(name.text(), true);
		config->keywords = dcx::parse_needles(host_->get_string("keywords").value_or(""), ';', kMaxKeywords, kMaxPatternBytes);
		config->mentionColor = colorByName(host_->get_string("mention_color").value_or("orange"), 0xE07000);
		config->keywordColor = colorByName(host_->get_string("keyword_color").value_or("teal"), 0x00909A);
		config->ownNick = host_->get_bool("own_nick").value_or(true);
		config->tthLinks = host_->get_bool("tth_links").value_or(true);
		config->emoji = host_->get_bool("emoji").value_or(false);
		const std::string issue = host_->get_string("issue_url").value_or("");
		if(!dcx::trim(issue).empty() && !parseIssueTemplate(issue, config->issuePrefix, config->issueSuffix)) {
			if(!warnedTemplate_.exchange(true)) host_->warning("the issue address is not used: it must be an https address with {} where the number goes");
		} else {
			warnedTemplate_ = false;
		}
		std::lock_guard<std::mutex> lock(mutex_);
		config_value_ = std::move(config);
	}

	std::shared_ptr<const Config> currentConfig() const {
		std::lock_guard<std::mutex> lock(mutex_);
		return config_value_;
	}

	// ---- the interceptor ---------------------------------------------------------------------------------------

	int32_t decorate(const dcapi2_decorate_event& message, dcapi2_intercept_ctx& ctx) {
		if(message.flags & DCAPI2_CHATF_SYSTEM) return DCAPI2_PASS;      // the program's own text: not a user's message
		const auto config = currentConfig();
		if(!config) return DCAPI2_PASS;
		const std::string_view whole = dcapi2::view(message.text);
		if(whole.empty()) return DCAPI2_PASS;
		const std::string_view text = dcx::truncate_utf8(whole, kMaxScanBytes);
		const std::string lower = dcx::to_lower(text);

		// What is looked for first is what wins where two marks meet, and a message that is full of one kind of thing does not
		// leave room for the others: links, then emoji, then names, then keywords.
		std::vector<Mark> found;
		found.reserve(32);

		if(config->tthLinks) {
			for(const auto& range: dcx::find_tth(text)) {
				if(found.size() >= kMaxCandidates) break;
				const auto word = text.substr(range.start, range.end - range.start);
				if(plausibleTth(word) && !insideAddress(text, range.start)) {
					found.push_back({ range.start, range.end, Kind::Link, "magnet:?xt=urn:tree:tiger:" + std::string(word) });
				}
			}
		}

		if(!config->issuePrefix.empty()) {
			for(const auto& reference: dcx::find_references(text)) {
				if(found.size() >= kMaxCandidates) break;
				if(insideAddress(text, reference.range.start)) continue;
				found.push_back({ reference.range.start, reference.range.end, Kind::Link,
					config->issuePrefix + std::to_string(reference.number) + config->issueSuffix });
			}
		}

		if(config->emoji) findEmoji(lower, text, found);

		// Your names and keywords. Not in what you wrote yourself: you know you said it.
		const auto own = config->ownNick ? ownNicks_.get(message.hub) : nullptr;
		const bool fromYou = own && dcx::iequals(dcapi2::view(message.nick), own->text);
		if(!fromYou) {
			if(own) search(own->needle, lower, Kind::Mention, found);
			for(const auto& name: config->names) search(name, lower, Kind::Mention, found);
			for(const auto& keyword: config->keywords) search(keyword, lower, Kind::Keyword, found);
		}
		if(found.empty()) return DCAPI2_PASS;

		for(const auto& mark: choose(std::move(found))) apply(ctx, *config, mark);
		return DCAPI2_PASS;
	}

	/** Every place `needle` occurs in `lower`, each once. */
	static void search(const dcx::Needle& needle, const std::string& lower, Kind kind, std::vector<Mark>& found) {
		if(needle.empty()) return;
		for(size_t from = 0; found.size() < kMaxCandidates;) {
			const size_t at = needle.find(lower, from);
			if(at == std::string_view::npos) break;
			const size_t end = at + needle.size();
			// The host takes a range only between characters. In text that is UTF-8 a match is always so; text that is not
			// (a hub may send anything) can have a stray byte of a character behind the match.
			if(end == lower.size() || (static_cast<unsigned char>(lower[end]) & 0xC0) != 0x80) found.push_back({ at, end, kind, std::string() });
			from = end;
		}
	}

	/** ":name:" for a name in the table, outside of addresses. */
	static void findEmoji(const std::string& lower, std::string_view text, std::vector<Mark>& found) {
		for(size_t i = 0; i < lower.size() && found.size() < kMaxCandidates;) {
			if(lower[i] != ':') { ++i; continue; }
			size_t j = i + 1;
			while(j < lower.size() && j - i <= 12 &&
				((lower[j] >= 'a' && lower[j] <= 'z') || (lower[j] >= '0' && lower[j] <= '9') || lower[j] == '_' || lower[j] == '+' || lower[j] == '-')) ++j;
			if(j < lower.size() && lower[j] == ':' && j > i + 1) {
				if(const char* emoji = emojiByName(std::string_view(lower).substr(i + 1, j - i - 1))) {
					if(!insideAddress(text, i)) found.push_back({ i, j + 1, Kind::Emoji, emoji });
					i = j + 1;
					continue;
				}
			}
			i = j;          // a colon that closes nothing may open the next one
		}
	}

	/** The marks that are to be applied: the strongest first, none over another, no more than kMaxMarks, then in order of position. */
	static std::vector<Mark> choose(std::vector<Mark> found) {
		std::stable_sort(found.begin(), found.end(), [](const Mark& a, const Mark& b) {
			if(a.kind != b.kind) return a.kind < b.kind;
			if(a.start != b.start) return a.start < b.start;
			return a.end - a.start > b.end - b.start;
		});
		std::vector<Mark> chosen;
		for(auto& mark: found) {
			if(chosen.size() >= kMaxMarks) break;
			bool free = true;
			for(const auto& other: chosen) if(mark.start < other.end && other.start < mark.end) { free = false; break; }
			if(free) chosen.push_back(std::move(mark));
		}
		std::sort(chosen.begin(), chosen.end(), [](const Mark& a, const Mark& b) { return a.start < b.start; });
		return chosen;
	}

	static void apply(dcapi2_intercept_ctx& ctx, const Config& config, const Mark& mark) {
		const auto start = static_cast<uint32_t>(mark.start), end = static_cast<uint32_t>(mark.end);
		// The host says no (and the mark is skipped) if a range is wrong or its allowance of marks is used up: nothing to do about it.
		switch(mark.kind) {
		case Kind::Link: ctx.link(&ctx, start, end, dcapi2::str(mark.text)); break;
		case Kind::Emoji: ctx.replace_range(&ctx, start, end, dcapi2::str(mark.text)); break;
		case Kind::Mention:
			ctx.style(&ctx, start, end, DCAPI2_STYLE_BOLD, 0);
			if(config.mentionColor != kNoColor) ctx.style(&ctx, start, end, DCAPI2_STYLE_COLOR, config.mentionColor);
			break;
		case Kind::Keyword:
			if(config.keywordColor != kNoColor) ctx.style(&ctx, start, end, DCAPI2_STYLE_COLOR, config.keywordColor);
			else ctx.style(&ctx, start, end, DCAPI2_STYLE_BOLD, 0);
			break;
		}
	}

	dcapi2::Host* host_ = nullptr;

	mutable std::mutex mutex_;                                          // guards the next one: a pointer is copied under it, no more
	std::shared_ptr<const Config> config_value_;
	dcx::OwnNicks ownNicks_;
	std::atomic<bool> warnedTemplate_ { false };

	dcapi2::Subscription decorate_, config_;
};

} // namespace

DCAPI2_PLUGIN(ChatHighlighter, "{ae66e769-869a-47ae-b4e8-10497b701a9e}", "Chat Highlighter", "1.0.0",
	DCAPI2_CAP_CHAT_INTERCEPT | DCAPI2_CAP_HUB_READ,
	0)
