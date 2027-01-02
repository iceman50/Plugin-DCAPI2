/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_PALETTE_H
#define PROTOCOL_ANALYZER_PALETTE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace protocol_analyzer {

/** A color, 0xRRGGBB. */
using Rgb = uint32_t;

/** What can have a color of its own in the list of messages and in the inspector. */
enum class Role {
	Background,
	AlternateBackground,
	Text,
	Timestamp,
	Counter,
	Incoming,
	Outgoing,
	Adc,
	Nmdc,
	Udp,
	Unknown,
	Address,
	Port,
	Peer,
	Message,
	SelectionBackground,
	SelectionText,
	HeaderBackground,
	HeaderText,
	InspectorBackground,
	InspectorText,
	InspectorHeading,
	InspectorLabel,
	InspectorFieldCode,
	InspectorValue,
	InspectorValid,
	InspectorWarning,
	InspectorError,
	InspectorRaw,
	Count
};

constexpr std::size_t ROLE_COUNT = static_cast<std::size_t>(Role::Count);

struct RoleInfo {
	Role role;
	/** What the user reads. */
	const char* label;
	/** The end of the keys "palette_light_..." and "palette_dark_...". */
	const char* key;
	Rgb light, dark;
};

/** Every role, in the order of the enumeration. */
const std::array<RoleInfo, ROLE_COUNT>& paletteRoles() noexcept;
const RoleInfo& roleInfo(Role role) noexcept;

/** The colors of the user, for the light and the dark appearance. Only what differs from the defaults is stored. */
class Palette {
public:
	Palette();

	/** Read the stored colors. What is not a color there counts as not set. */
	void load();

	Rgb get(Role role, bool dark) const noexcept;
	/** Change a color, and store it. */
	void set(Role role, bool dark, Rgb color);
	void reset(Role role, bool dark);
	void reset(bool dark);

private:
	static std::string keyOf(Role role, bool dark);

	std::array<Rgb, ROLE_COUNT> light {}, dark {};
};

} // namespace protocol_analyzer

#endif
