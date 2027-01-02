/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef PROTOCOL_ANALYZER_CAPTURE_BUILDER_H
#define PROTOCOL_ANALYZER_CAPTURE_BUILDER_H

#include "Capture.h"

#include <dcapi2.h>

#include <cstdint>
#include <string>

namespace protocol_analyzer {

/**
 * How the capture layer turns host object ids into the names the table shows.
 * The plugin implements it with host calls (and a bounded cache); tests
 * implement it with a fake. Implementations must not throw.
 */
class PeerNames {
public:
	virtual ~PeerNames() = default;
	/** "Hub <url>", or a fallback such as "Hub #12" when the hub is unknown. */
	virtual std::string hubLabel(dcapi2_id hub) = 0;
	/** "User <nick> <hub url>", or a fallback such as "Peer #7". */
	virtual std::string peerLabel(dcapi2_id peer) = 0;
};

constexpr std::size_t MAX_CAPTURE_MESSAGE_BYTES = 64 * 1024;
constexpr std::size_t MAX_CAPTURE_ADDRESS_BYTES = 256;
constexpr std::size_t MAX_CAPTURE_PEER_BYTES = 1024;

/** True for the six DCAPI2_EV_NET_* events. */
bool isNetworkEvent(int32_t event) noexcept;

/**
 * Convert one DCAPI2 network event into a CaptureEvent.
 *
 *  - `event` is the event number the callback received; it decides the
 *    direction, and the event struct's channel decides the transport label.
 *  - The payload is converted from the hub's charset (`encoding`) to UTF-8 and
 *    bounded to MAX_CAPTURE_MESSAGE_BYTES without splitting a character.
 *  - A payload flagged binary is not copied at all.
 *  - Every host-supplied label is sanitized for display.
 *
 * Returns false when the event is not worth recording (too short to be a
 * dcapi2_net_event of this version, not a network event, or an empty datagram)
 * and leaves `out` untouched. An empty line on a hub or peer connection is a
 * keep-alive and is recorded.
 */
bool buildCaptureEvent(int32_t event, const dcapi2_net_event& net,
	PeerNames& names, CaptureEvent& out);

} // namespace protocol_analyzer

#endif
