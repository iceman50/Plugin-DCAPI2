/*
* Copyright (C) 2022-2026 iceman50
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with this program; if not, write to the Free Software
* Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
*/

#ifndef PROTOCOL_ANALYZER_CORE_H
#define PROTOCOL_ANALYZER_CORE_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace protocol_analyzer {

/** Overall structural validity of the decoded frame. */
enum class Status {
	Valid,
	Warning,
	Invalid
};

/** Per-call presentation policy. Parsing and classification are unaffected. */
struct AnalysisOptions {
	bool redactSensitiveValues = true;
};

/** One decoded positional or named protocol value. */
struct Field {
	/** Stable machine-readable field identifier used by tests and renderers. */
	std::string code;
	/** Human-readable explanation of the field's protocol meaning. */
	std::string name;
	/** Optional longer explanation supplied by the XML definition catalog. */
	std::string description;
	/** Sanitized decoded value, or <redacted> when policy requires it. */
	std::string value;
	/** True when the source value contains credentials or private identity data. */
	bool sensitive = false;
};

/**
 * Bounded, presentation-safe analysis of one captured frame.
 *
 * `family` is the decoded wire family, which may differ from the caller's
 * transport label. In particular, a UDP capture becomes ADC or NMDC only when
 * its framing supplies enough evidence; otherwise its family is Unknown and
 * its routing remains UDP.
 */
struct Result {
	/** Detected wire family: ADC, NMDC, or Unknown. */
	std::string family;
	/** Complete command token as it appeared on the wire (for example BINF). */
	std::string command;
	/** Family-level action without routing information (for example INF). */
	std::string action;
	/** Human-readable command name. */
	std::string name;
	/** Optional longer explanation supplied by the XML definition catalog. */
	std::string description;
	/** Broad functional grouping used by filters and colors. */
	std::string category;
	/** Routing type or transport context. */
	std::string routing;
	/** Short, bounded description suitable for the capture table. */
	std::string summary;
	/** Sanitized and policy-redacted wire representation. */
	std::string safeMessage;
	std::vector<Field> fields;
	std::vector<std::string> warnings;
	Status status = Status::Valid;
	/** False for unknown/vendor commands and unclassified payloads. */
	bool known = true;
	/** True when any source field was considered sensitive. */
	bool sensitive = false;
	/** Records the policy used to construct fields and safeMessage. */
	bool redactionEnabled = true;
	/*
	 * A BLOM HSND command is followed by an opaque, unframed byte stream. The
	 * host delivers that stream as a separate payload event; PayloadTracker
	 * uses this hint, together with the connection and direction, to name it.
	 */
	bool binaryPayloadFollows = false;
	bool binaryPayload = false;
	std::size_t expectedBinaryPayloadBytes = 0;
	std::size_t observedBinaryPayloadBytes = 0;
	std::string binaryPayloadType;
};

/*
 * Analyze one host-delivered protocol command or UDP datagram.
 *
 * Input is bounded again here even though the capture layer already imposes a
 * limit. Unknown commands are retained as structured warnings, never rejected
 * or executed. safeMessage is suitable for display, clipboard output, and
 * persistent logging. Authentication/private identity values are redacted by
 * default; callers may explicitly disable redaction for diagnostic use.
 *
 * ADC and NMDC labels supplied by the host are authoritative because the host
 * knows the connection negotiation. UDP is only a transport label, so its
 * payload is classified conservatively from complete ADC/NMDC framing. Other
 * labels are kept opaque and are never guessed from a leading character.
 */
Result analyze(const std::string& displayedProtocol, const std::string& raw);
Result analyze(const std::string& displayedProtocol, const std::string& raw,
	const AnalysisOptions& options);

/*
 * Build a display-safe result for a correlated opaque transfer payload.
 * No payload bytes are accepted or retained: callers pass only the observed
 * byte count, preventing arbitrary binary data from reaching text controls.
 */
Result analyzeBinaryPayload(const std::string& displayedProtocol,
	const std::string& transferType, std::size_t observedBytes,
	std::size_t expectedBytes);

/*
 * Build a display-safe result for a payload the host flagged as binary (the
 * DCAPI2 DCAPI2_NETF_BINARY flag). Only the byte count is accepted: the bytes
 * themselves never reach this library, so they cannot reach a text control.
 */
Result analyzeBinaryTransfer(const std::string& displayedProtocol,
	std::uint64_t byteCount);

/*
 * Names the opaque bytes of an ADC Bloom-filter transfer.
 *
 * A client answers a hub's `IGET blom` request with an `HSND blom` command and
 * then sends the filter itself as raw bytes on the same hub connection. The
 * host flags those bytes as binary, so they never reach analyze(); this class
 * remembers what the commands before them announced and, when a flagged
 * payload follows on the same connection and in the same direction, describes
 * it as the announced Bloom filter.
 *
 * Give it every analyzed command and every flagged payload of one capture, in
 * arrival order. Only hub connections carry Bloom transfers, so a caller
 * passes it hub traffic and nothing else. It never holds payload bytes, its
 * state is bounded in size and in age, and it is not thread safe: use it from
 * one thread.
 */
class PayloadTracker {
public:
	using Clock = std::chrono::steady_clock;

	/*
	 * Remember what one analyzed line announces. `connection` identifies the
	 * hub connection that carried the line and `sending` is its direction.
	 * Lines that announce nothing are ignored.
	 */
	void observeCommand(std::uint64_t connection, bool sending,
		const Result& analysis, Clock::time_point observed);

	/*
	 * Analyze a payload the host flagged as binary; only its byte count is
	 * accepted. It is described as a Bloom filter when an outgoing `HSND blom`
	 * announced it on the same connection a moment earlier (the result then
	 * says whether the hub's `IGET blom` was seen too) and as an opaque binary
	 * payload otherwise.
	 */
	Result analyzePayload(std::uint64_t connection, bool sending,
		const std::string& displayedProtocol, std::uint64_t byteCount,
		Clock::time_point observed);

	/* Forget everything announced so far, for example when a capture is cleared. */
	void reset() noexcept;

private:
	/* An incoming `IGET blom`, waiting for the `HSND blom` that answers it. */
	struct Request {
		std::uint64_t connection = 0;
		std::uint64_t bytes = 0;
		bool hasK = false;
		std::uint64_t k = 0;
		bool hasH = false;
		std::uint64_t h = 0;
		Clock::time_point expires;
	};

	/* An outgoing `HSND blom` that announced a filter which has not arrived yet. */
	struct Announcement {
		std::uint64_t connection = 0;
		std::uint64_t bytes = 0;
		bool requestSeen = false;
		Clock::time_point expires;
	};

	void expire(Clock::time_point now);

	std::deque<Request> requests_;
	std::deque<Announcement> announcements_;
};

/* Produce a bounded, control-character-safe inspector representation. */
std::string formatDetails(const Result& result);

const char* statusName(Status status) noexcept;

} // namespace protocol_analyzer

#endif
