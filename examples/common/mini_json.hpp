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

struct Value {
	enum class Type { Null, Bool, Number, String, Array, Object };

	Type type = Type::Null;
	bool boolean = false;
	double number = 0;
	std::string string;
	std::vector<Value> items;                              // an array's elements
	std::vector<std::pair<std::string, Value>> members;    // an object's members, in the order they were written

	bool is_object() const noexcept { return type == Type::Object; }
	bool is_array() const noexcept { return type == Type::Array; }
	bool is_string() const noexcept { return type == Type::String; }

	/** The member of an object with this name (the first, if it is repeated), or nullptr. */
	const Value* get(std::string_view key) const noexcept {
		if(type != Type::Object) return nullptr;
		for(const auto& member: members) if(member.first == key) return &member.second;
		return nullptr;
	}

	/** The text of a string member, or `fallback` when it is missing or not a string. */
	std::string string_or(std::string_view key, std::string_view fallback = {}) const {
		const auto* value = get(key);
		return value && value->type == Type::String ? value->string : std::string(fallback);
	}

	bool bool_or(std::string_view key, bool fallback = false) const noexcept {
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
	Reader(std::string_view text, const Limits& limits) : text_(text), limits_(limits) {}

	bool run(Value& out, std::string* error) {
		skip_space();
		if(!value(out, 0)) { report(error); return false; }
		skip_space();
		if(pos_ != text_.size()) { fail("unexpected text after the value"); report(error); return false; }
		return true;
	}

private:
	void fail(const char* what) { if(!error_) error_ = what; }
	void report(std::string* error) const {
		if(error) *error = std::string(error_ ? error_ : "invalid JSON") + " (at byte " + std::to_string(pos_) + ")";
	}

	void skip_space() noexcept {
		while(pos_ < text_.size() && (text_[pos_] == ' ' || text_[pos_] == '\t' || text_[pos_] == '\n' || text_[pos_] == '\r')) ++pos_;
	}

	bool literal(std::string_view word) noexcept {
		if(text_.substr(pos_, word.size()) != word) return false;
		pos_ += word.size();
		return true;
	}

	bool value(Value& out, size_t depth) {
		if(++nodes_ > limits_.max_nodes) { fail("too many values"); return false; }
		if(pos_ >= text_.size()) { fail("unexpected end of the text"); return false; }
		const char c = text_[pos_];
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
		if(depth >= limits_.max_depth) { fail("nested too deeply"); return false; }
		out.type = Value::Type::Object;
		++pos_;                                   // {
		skip_space();
		if(pos_ < text_.size() && text_[pos_] == '}') { ++pos_; return true; }
		for(;;) {
			skip_space();
			if(pos_ >= text_.size() || text_[pos_] != '"') { fail("an object member needs a name in quotes"); return false; }
			std::string key;
			if(!string(key)) return false;
			skip_space();
			if(pos_ >= text_.size() || text_[pos_] != ':') { fail("expected ':'"); return false; }
			++pos_;
			skip_space();
			out.members.emplace_back(std::move(key), Value());
			if(!value(out.members.back().second, depth + 1)) return false;
			skip_space();
			if(pos_ >= text_.size()) { fail("unexpected end of the text"); return false; }
			if(text_[pos_] == ',') { ++pos_; continue; }
			if(text_[pos_] == '}') { ++pos_; return true; }
			fail("expected ',' or '}'");
			return false;
		}
	}

	bool array(Value& out, size_t depth) {
		if(depth >= limits_.max_depth) { fail("nested too deeply"); return false; }
		out.type = Value::Type::Array;
		++pos_;                                   // [
		skip_space();
		if(pos_ < text_.size() && text_[pos_] == ']') { ++pos_; return true; }
		for(;;) {
			skip_space();
			out.items.emplace_back();
			if(!value(out.items.back(), depth + 1)) return false;
			skip_space();
			if(pos_ >= text_.size()) { fail("unexpected end of the text"); return false; }
			if(text_[pos_] == ',') { ++pos_; continue; }
			if(text_[pos_] == ']') { ++pos_; return true; }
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
		if(pos_ + 4 > text_.size()) return false;
		uint32_t value = 0;
		for(size_t i = 0; i < 4; ++i) {
			const int digit = hex_digit(text_[pos_ + i]);
			if(digit < 0) return false;
			value = value * 16 + static_cast<uint32_t>(digit);
		}
		pos_ += 4;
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
		++pos_;                                   // the opening quote
		for(;;) {
			if(pos_ >= text_.size()) { fail("the string is not closed"); return false; }
			const char c = text_[pos_++];
			if(c == '"') return true;
			if(static_cast<unsigned char>(c) < 0x20) { fail("a control character in a string"); return false; }
			if(c != '\\') { out += c; continue; }
			if(pos_ >= text_.size()) { fail("the string is not closed"); return false; }
			const char e = text_[pos_++];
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
					const size_t saved = pos_;
					if(pos_ + 1 < text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
						pos_ += 2;
						if(hex4(low) && low >= 0xDC00 && low <= 0xDFFF) cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
						else { pos_ = saved; cp = 0xFFFD; }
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
		const size_t start = pos_;
		if(text_[pos_] == '-') ++pos_;
		if(pos_ >= text_.size()) { fail("a number ends too soon"); return false; }
		if(text_[pos_] == '0') {
			++pos_;
		} else if(text_[pos_] >= '1' && text_[pos_] <= '9') {
			while(pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
		} else {
			fail("invalid number");
			return false;
		}
		if(pos_ < text_.size() && text_[pos_] == '.') {
			++pos_;
			const size_t digits = pos_;
			while(pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
			if(pos_ == digits) { fail("invalid number"); return false; }
		}
		if(pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
			++pos_;
			if(pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
			const size_t digits = pos_;
			while(pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
			if(pos_ == digits) { fail("invalid number"); return false; }
		}
		double parsed = 0;
		if(!to_double(text_.substr(start, pos_ - start), parsed)) { fail("invalid number"); return false; }
		out.type = Value::Type::Number;
		out.number = parsed;
		return true;
	}

	/** The grammar has been checked: `digits` is -?int(.frac)?([eE][+-]?exp)? and nothing else. A value too large for a double
	 * is still well-formed JSON: it becomes 0 (a stand-in, as in most readers) and the reading goes on. */
	static bool to_double(std::string_view digits, double& out) {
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

	std::string_view text_;
	Limits limits_;
	size_t pos_ = 0;
	size_t nodes_ = 0;
	const char* error_ = nullptr;
};

} // namespace detail

/** Read `text` into `out`. Returns false (and says why in `error`, if given) for anything that is not one well-formed JSON value. */
inline bool parse(std::string_view text, Value& out, std::string* error = nullptr, const Limits& limits = Limits()) {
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
