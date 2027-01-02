/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef PROTOCOL_ANALYZER_CAPTURE_H
#define PROTOCOL_ANALYZER_CAPTURE_H

#include <cstdint>
#include <string>

namespace protocol_analyzer {

/**
 * One captured line or datagram, already converted to UTF-8 and bounded, on its
 * way from the host callback to the capture engine.
 *
 * The capture layer fills it on the plugin's dispatcher thread; the engine
 * puts it into its bounded queue and analyzes it on a thread of its own.
 */
struct CaptureEvent {
	/** True for what the program sent, false for what it received. */
	bool sending = false;
	/** Transport as the table shows it: "ADC", "NMDC", "UDP" or "Unknown". */
	std::string protocol;
	/** Remote address, "" when the host does not know it. */
	std::string ip;
	uint32_t port = 0;
	/** "Hub <url>", "User <nick> <hub>", "UDP datagram", or an id fallback. */
	std::string peer;
	/**
	 * The host's id of the hub connection that carried a hub line or payload;
	 * 0 for peer connections and datagrams. Unlike `peer`, which is a label
	 * that can change once the host learns the hub's address, it names the same
	 * connection for as long as it lives.
	 */
	uint64_t hub = 0;
	/** UTF-8 text of the line. Always empty for a binary payload. */
	std::string message;
	/** The host marked the payload as binary: only `originalBytes` is kept. */
	bool binary = false;
	/** Size of the payload before the host capped it. */
	uint64_t originalBytes = 0;
	/** The host cut the payload to the subscription's cap. */
	bool truncated = false;
	/** The host removed credentials from the line. */
	bool redacted = false;
	/** The transport was encrypted. */
	bool tls = false;
};

} // namespace protocol_analyzer

#endif
