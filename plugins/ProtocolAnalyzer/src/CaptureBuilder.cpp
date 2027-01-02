/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "CaptureBuilder.h"
#include "TextConv.h"

#include <dcapi2.hpp>

#include <algorithm>
#include <string_view>
#include <utility>

namespace protocol_analyzer {

namespace {

bool isOutgoing(int32_t event) noexcept {
	return event == DCAPI2_EV_NET_HUB_OUT || event == DCAPI2_EV_NET_PEER_OUT ||
		event == DCAPI2_EV_NET_UDP_OUT;
}

const char* transportLabel(const dcapi2_net_event& net) noexcept {
	if(net.channel == DCAPI2_NET_UDP) {
		// A datagram carries no negotiated protocol; the analyzer classifies it
		// from complete ADC or NMDC framing, so the table keeps the transport.
		return "UDP";
	}
	switch(net.protocol) {
	case DCAPI2_PROTO_ADC: return "ADC";
	case DCAPI2_PROTO_NMDC: return "NMDC";
	default: return "Unknown";
	}
}

/**
 * Whether a datagram is a search result of NMDC. The host calls every datagram
 * with a control character in it binary, and this one always has some: 0x05 is
 * between its parts.
 */
bool isSearchResult(std::string_view bytes) noexcept {
	return bytes.substr(0, 4) == "$SR " && std::none_of(bytes.begin(), bytes.end(), [](char c) {
		const auto byte = static_cast<unsigned char>(c);
		return byte < 0x20 && byte != 0x05 && byte != '\t' && byte != '\n' && byte != '\r';
	});
}

} // unnamed namespace

bool isNetworkEvent(int32_t event) noexcept {
	return event >= DCAPI2_EV_NET_HUB_IN && event <= DCAPI2_EV_NET_UDP_OUT;
}

bool buildCaptureEvent(int32_t event, const dcapi2_net_event& net,
	PeerNames& names, CaptureEvent& out)
{
	if(!isNetworkEvent(event) || !DCAPI2_HAS(&net, dcapi2_net_event, payload)) {
		return false;
	}

	const auto bytes = dcapi2::view(net.payload);
	const bool binary = (net.flags & DCAPI2_NETF_BINARY) != 0 && !(net.channel == DCAPI2_NET_UDP && isSearchResult(bytes));
	// An empty line on a hub or peer connection is a keep-alive, which the
	// analyzer classifies; an empty datagram carries nothing to show.
	if(!binary && bytes.empty() && net.channel == DCAPI2_NET_UDP) {
		return false;
	}

	CaptureEvent result;
	result.sending = isOutgoing(event) || (net.flags & DCAPI2_NETF_OUT) != 0;
	result.protocol = transportLabel(net);
	result.ip = sanitizeDisplayText(dcapi2::view(net.ip), MAX_CAPTURE_ADDRESS_BYTES);
	result.port = net.port;
	result.tls = (net.flags & DCAPI2_NETF_TLS) != 0;
	result.redacted = (net.flags & DCAPI2_NETF_REDACTED) != 0;
	result.truncated = (net.flags & DCAPI2_NETF_TRUNCATED) != 0;
	result.originalBytes = net.original_len != 0 ? net.original_len :
		static_cast<uint64_t>(bytes.size());

	switch(net.channel) {
	case DCAPI2_NET_HUB:
		result.peer = names.hubLabel(net.hub);
		result.hub = net.hub;
		break;
	case DCAPI2_NET_PEER:
		result.peer = names.peerLabel(net.peer);
		break;
	default:
		result.peer = "UDP datagram";
		break;
	}
	result.peer = sanitizeDisplayText(result.peer, MAX_CAPTURE_PEER_BYTES);

	if(binary) {
		result.binary = true;
	} else {
		result.message = convertToUtf8(bytes, dcapi2::view(net.encoding));
		if(truncateUtf8(result.message, MAX_CAPTURE_MESSAGE_BYTES)) {
			result.truncated = true;
		}
	}

	out = std::move(result);
	return true;
}

} // namespace protocol_analyzer
