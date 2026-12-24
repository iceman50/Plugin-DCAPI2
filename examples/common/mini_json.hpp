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
 * A small JSON reader (RFC 8259) for what a plugin downloads with http_get.
 *
 * The answer of a web server is input from outside, and the reader is written for that: it checks the grammar strictly, refuses
 * input nested deeper than max_depth (so a long run of '[' cannot exhaust the stack), refuses input with more than max_nodes
 * values (so a small request cannot become a large allocation), and never reads past the end of the text it was given. It is
 * a real parser, not a search for "key": in the text: a release note that quotes "tag_name": inside a string is just a string.
 *
 * Strings come out as UTF-8 (\uXXXX escapes, surrogate pairs included, are decoded; a lone surrogate becomes U+FFFD).
 * Numbers are read as double: enough for the counters and ids a plugin looks at, not for 64-bit integers.
 */

#ifndef DCX_MINI_JSON_HPP
#define DCX_MINI_JSON_HPP

#include <cerrno>
#include <charconv>
#include <clocale>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace dcx { namespace json {

using std::string_view, std::to_string;
using std::pair, std::vector;

struct Value {
	enum class Type { Null, Bool, Number, String, Array, Object };

	Type type = Type::Null;
	bool boolean = false;
	double number = 0;
	std::string string;
	vector<Value> items;                         // an array's elements
	vector<pair<std::string, Value>> members;    // an object's members, in the order they were written

	bool is_object() const noexcept { return type == Type::Object; }
	bool is_array() const noexcept { return type == Type::Array; }
	bool is_string() const noexcept { return type == Type::String; }

	/** The member of an object with this name (the first, if it is repeated), or nullptr. */
	const Value* get(string_view key) const noexcept {
		if(type != Type::Object) return nullptr;
		for(const auto& member: members) if(member.first == key) return &member.second;
		return nullptr;
	}

	/** The text of a string member, or `fallback` when it is missing or not a string. */
	std::string string_or(string_view key, string_view fallback = {}) const {
		const auto* value = get(key);
		return value && value->type == Type::String ? value->string : std::string(fallback);
	}

	bool bool_or(string_view key, bool fallback = false) const noexcept {
		const auto* value = get(key);
		return value && value->type == Type::Bool ? value->boolean : fallback;
	}
};

struct Limits {
	size_t max_depth = 32;
	size_t max_nodes = 200000;
};

namespace detail {

class Reader {
public:
	Reader(string_view text, const Limits& limits) : input(text), bounds(limits) {}

	bool run(Value& out, std::string* error) {
		skip_space();
		if(!value(out, 0)) { report(error); return false; }
		skip_space();
		if(cursor != input.size()) { fail("unexpected text after the value"); report(error); return false; }
		return true;
	}

private:
	void fail(const char* what) { if(!failure) failure = what; }
	void report(std::string* error) const {
		if(error) *error = std::string(failure ? failure : "invalid JSON") + " (at byte " + to_string(cursor) + ")";
	}

	void skip_space() noexcept {
		while(cursor < input.size() && (input[cursor] == ' ' || input[cursor] == '\t' || input[cursor] == '\n' || input[cursor] == '\r')) ++cursor;
	}

	bool literal(string_view word) noexcept {
		if(input.substr(cursor, word.size()) != word) return false;
		cursor += word.size();
		return true;
	}

	bool value(Value& out, size_t depth) {
		if(++nodes > bounds.max_nodes) { fail("too many values"); return false; }
		if(cursor >= input.size()) { fail("unexpected end of the text"); return false; }
		const char c = input[cursor];
		if(c == '{') return object(out, depth);
		if(c == '[') return array(out, depth);
		if(c == '"') { out.type = Value::Type::String; return string(out.string); }
		if(c == 't') { if(!literal("true")) { fail("invalid literal"); return false; } out.type = Value::Type::Bool; out.boolean = true; return true; }
		if(c == 'f') { if(!literal("false")) { fail("invalid literal"); return false; } out.type = Value::Type::Bool; out.boolean = false; return true; }
		if(c == 'n') { if(!literal("null")) { fail("invalid literal"); return false; } out.type = Value::Type::Null; return true; }
		if(c == '-' || (c >= '0' && c <= '9')) return number(out);
		fail("unexpected character");
		return false;
	}

	bool object(Value& out, size_t depth) {
		if(depth >= bounds.max_depth) { fail("nested too deeply"); return false; }
		out.type = Value::Type::Object;
		++cursor;                                   // {
		skip_space();
		if(cursor < input.size() && input[cursor] == '}') { ++cursor; return true; }
		for(;;) {
			skip_space();
			if(cursor >= input.size() || input[cursor] != '"') { fail("an object member needs a name in quotes"); return false; }
			std::string key;
			if(!string(key)) return false;
			skip_space();
			if(cursor >= input.size() || input[cursor] != ':') { fail("expected ':'"); return false; }
			++cursor;
			skip_space();
			out.members.emplace_back(std::move(key), Value());
			if(!value(out.members.back().second, depth + 1)) return false;
			skip_space();
			if(cursor >= input.size()) { fail("unexpected end of the text"); return false; }
			if(input[cursor] == ',') { ++cursor; continue; }
			if(input[cursor] == '}') { ++cursor; return true; }
			fail("expected ',' or '}'");
			return false;
		}
	}

	bool array(Value& out, size_t depth) {
		if(depth >= bounds.max_depth) { fail("nested too deeply"); return false; }
		out.type = Value::Type::Array;
		++cursor;                                   // [
		skip_space();
		if(cursor < input.size() && input[cursor] == ']') { ++cursor; return true; }
		for(;;) {
			skip_space();
			out.items.emplace_back();
			if(!value(out.items.back(), depth + 1)) return false;
			skip_space();
			if(cursor >= input.size()) { fail("unexpected end of the text"); return false; }
			if(input[cursor] == ',') { ++cursor; continue; }
			if(input[cursor] == ']') { ++cursor; return true; }
			fail("expected ',' or ']'");
			return false;
		}
	}

	static int hex_digit(char c) noexcept {
		if(c >= '0' && c <= '9') return c - '0';
		if(c >= 'a' && c <= 'f') return c - 'a' + 10;
		if(c >= 'A' && c <= 'F') return c - 'A' + 10;
		return -1;
	}

	bool hex4(uint32_t& out) noexcept {
		if(cursor + 4 > input.size()) return false;
		uint32_t value = 0;
		for(size_t i = 0; i < 4; ++i) {
			const int digit = hex_digit(input[cursor + i]);
			if(digit < 0) return false;
			value = value * 16 + static_cast<uint32_t>(digit);
		}
		cursor += 4;
		out = value;
		return true;
	}

	static void append_utf8(std::string& out, uint32_t cp) {
		if(cp < 0x80) { out += static_cast<char>(cp); }
		else if(cp < 0x800) { out += static_cast<char>(0xC0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
		else if(cp < 0x10000) {
			out += static_cast<char>(0xE0 | (cp >> 12)); out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F));
		} else {
			out += static_cast<char>(0xF0 | (cp >> 18)); out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
			out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F));
		}
	}

	bool string(std::string& out) {
		++cursor;                                   // the opening quote
		for(;;) {
			if(cursor >= input.size()) { fail("the string is not closed"); return false; }
			const char c = input[cursor++];
			if(c == '"') return true;
			if(static_cast<unsigned char>(c) < 0x20) { fail("a control character in a string"); return false; }
			if(c != '\\') { out += c; continue; }
			if(cursor >= input.size()) { fail("the string is not closed"); return false; }
			const char e = input[cursor++];
			switch(e) {
			case '"': out += '"'; break;
			case '\\': out += '\\'; break;
			case '/': out += '/'; break;
			case 'b': out += '\b'; break;
			case 'f': out += '\f'; break;
			case 'n': out += '\n'; break;
			case 'r': out += '\r'; break;
			case 't': out += '\t'; break;
			case 'u': {
				uint32_t cp = 0;
				if(!hex4(cp)) { fail("a bad \\u escape"); return false; }
				if(cp >= 0xD800 && cp <= 0xDBFF) {                       // the first half of a surrogate pair
					uint32_t low = 0;
					const size_t saved = cursor;
					if(cursor + 1 < input.size() && input[cursor] == '\\' && input[cursor + 1] == 'u') {
						cursor += 2;
						if(hex4(low) && low >= 0xDC00 && low <= 0xDFFF) cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
						else { cursor = saved; cp = 0xFFFD; }
					} else {
						cp = 0xFFFD;
					}
				} else if(cp >= 0xDC00 && cp <= 0xDFFF) {
					cp = 0xFFFD;                                          // a lone second half
				}
				append_utf8(out, cp);
				break;
			}
			default: fail("an unknown escape in a string"); return false;
			}
		}
	}

	bool number(Value& out) {
		const size_t start = cursor;
		if(input[cursor] == '-') ++cursor;
		if(cursor >= input.size()) { fail("a number ends too soon"); return false; }
		if(input[cursor] == '0') {
			++cursor;
		} else if(input[cursor] >= '1' && input[cursor] <= '9') {
			while(cursor < input.size() && input[cursor] >= '0' && input[cursor] <= '9') ++cursor;
		} else {
			fail("invalid number");
			return false;
		}
		if(cursor < input.size() && input[cursor] == '.') {
			++cursor;
			const size_t digits = cursor;
			while(cursor < input.size() && input[cursor] >= '0' && input[cursor] <= '9') ++cursor;
			if(cursor == digits) { fail("invalid number"); return false; }
		}
		if(cursor < input.size() && (input[cursor] == 'e' || input[cursor] == 'E')) {
			++cursor;
			if(cursor < input.size() && (input[cursor] == '+' || input[cursor] == '-')) ++cursor;
			const size_t digits = cursor;
			while(cursor < input.size() && input[cursor] >= '0' && input[cursor] <= '9') ++cursor;
			if(cursor == digits) { fail("invalid number"); return false; }
		}
		double parsed = 0;
		if(!to_double(input.substr(start, cursor - start), parsed)) { fail("invalid number"); return false; }
		out.type = Value::Type::Number;
		out.number = parsed;
		return true;
	}

	/** The grammar has been checked: `digits` is -?int(.frac)?([eE][+-]?exp)? and nothing else. A value too large for a double
	 * is still well-formed JSON: it becomes 0 (a stand-in, as in most readers) and the reading goes on. */
	static bool to_double(string_view digits, double& out) {
#if defined(DCX_JSON_NO_FROM_CHARS) || !defined(__cpp_lib_to_chars) || __cpp_lib_to_chars < 201611L
		// A standard library without floating-point from_chars (libc++ before LLVM 20, for one): strtod, which reads the decimal
		// point of the current locale, so the '.' is changed to it.
		std::string text(digits);
		const char* point = std::localeconv()->decimal_point;
		if(point && *point && *point != '.') for(char& c: text) if(c == '.') c = *point;
		char* end = nullptr;
		errno = 0;
		const double value = std::strtod(text.c_str(), &end);
		if(end != text.c_str() + text.size()) return false;
		out = (errno == ERANGE && (value > 1 || value < -1)) ? 0 : value;       // overflow becomes 0; an underflow is just a tiny number
		return true;
#else
		const auto result = std::from_chars(digits.data(), digits.data() + digits.size(), out);
		if(result.ec == std::errc::result_out_of_range) { out = 0; return true; }
		return result.ec == std::errc() && result.ptr == digits.data() + digits.size();
#endif
	}

	string_view input;
	Limits bounds;
	size_t cursor = 0;
	size_t nodes = 0;
	const char* failure = nullptr;
};

} // namespace detail

/** Read `text` into `out`. Returns false (and says why in `error`, if given) for anything that is not one well-formed JSON value. */
inline bool parse(string_view text, Value& out, std::string* error = nullptr, const Limits& limits = Limits()) {
	out = Value();
	try {
		detail::Reader reader(text, limits);
		if(reader.run(out, error)) return true;
	} catch(...) {
		if(error) *error = "out of memory";
	}
	out = Value();
	return false;
}

}} // namespace dcx::json

#endif // DCX_MINI_JSON_HPP
