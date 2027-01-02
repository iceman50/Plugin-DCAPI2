/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "Palette.h"
#include "HostBridge.h"

namespace protocol_analyzer {

namespace {

// A stored color is a number with this mark, blue before red. (Both are from the first version, and stored colors stay valid.)
constexpr int64_t STORED_MARK = 0x01000000;

int64_t encode(Rgb color) noexcept {
	return STORED_MARK | ((color & 0x0000ff) << 16) | (color & 0x00ff00) | ((color & 0xff0000) >> 16);
}

bool decode(int64_t stored, Rgb& color) noexcept {
	if((stored & ~int64_t { 0xffffff }) != STORED_MARK) return false;
	const auto value = static_cast<Rgb>(stored & 0xffffff);
	color = ((value & 0x0000ff) << 16) | (value & 0x00ff00) | ((value & 0xff0000) >> 16);
	return true;
}

constexpr std::array<RoleInfo, ROLE_COUNT> ROLES {{
	{ Role::Background, "Row background", "background", 0xffffff, 0x1e293b },
	{ Role::AlternateBackground, "Alternate row", "alternate_background", 0xf8fafc, 0x182235 },
	{ Role::Text, "Default text", "text", 0x1e293b, 0xe2e8f0 },
	{ Role::Timestamp, "Timestamp", "timestamp", 0x475569, 0x94a3b8 },
	{ Role::Counter, "Message number", "counter", 0x64748b, 0x94a3b8 },
	{ Role::Incoming, "Incoming direction", "incoming", 0x16a34a, 0x4ade80 },
	{ Role::Outgoing, "Outgoing direction", "outgoing", 0x2563eb, 0x60a5fa },
	{ Role::Adc, "ADC protocol", "adc", 0x2563eb, 0x60a5fa },
	{ Role::Nmdc, "NMDC protocol", "nmdc", 0x7c3aed, 0xc4b5fd },
	{ Role::Udp, "UDP protocol", "udp", 0xb45309, 0xfbbf24 },
	{ Role::Unknown, "Unknown protocol", "unknown", 0x64748b, 0x94a3b8 },
	{ Role::Address, "Network address", "address", 0x0f766e, 0x5eead4 },
	{ Role::Port, "Port", "port", 0x64748b, 0x94a3b8 },
	{ Role::Peer, "Peer", "peer", 0x6d28d9, 0xc4b5fd },
	{ Role::Message, "Message body", "message", 0x1e293b, 0xe2e8f0 },
	{ Role::SelectionBackground, "Selected row", "selection_background", 0x2563eb, 0x2563eb },
	{ Role::SelectionText, "Selected text", "selection_text", 0xffffff, 0xffffff },
	{ Role::HeaderBackground, "Header background", "header_background", 0xf1f5f9, 0x162032 },
	{ Role::HeaderText, "Header text", "header_text", 0x475569, 0x94a3b8 },
	{ Role::InspectorBackground, "Inspector background", "inspector_background", 0xffffff, 0x1e293b },
	{ Role::InspectorText, "Inspector default text", "inspector_text", 0x1e293b, 0xe2e8f0 },
	{ Role::InspectorHeading, "Inspector headings", "inspector_heading", 0x1d4ed8, 0x60a5fa },
	{ Role::InspectorLabel, "Inspector labels", "inspector_label", 0x475569, 0x94a3b8 },
	{ Role::InspectorFieldCode, "Inspector field codes", "inspector_field_code", 0x7c3aed, 0xc4b5fd },
	{ Role::InspectorValue, "Inspector values", "inspector_value", 0x0f172a, 0xe2e8f0 },
	{ Role::InspectorValid, "Inspector valid status", "inspector_valid", 0x16a34a, 0x4ade80 },
	{ Role::InspectorWarning, "Inspector warnings", "inspector_warning", 0xb45309, 0xfbbf24 },
	{ Role::InspectorError, "Inspector errors", "inspector_error", 0xdc2626, 0xf87171 },
	{ Role::InspectorRaw, "Inspector raw message", "inspector_raw", 0x64748b, 0x94a3b8 }
}};

constexpr bool inOrder() {
	for(std::size_t i = 0; i < ROLE_COUNT; ++i) {
		if(static_cast<std::size_t>(ROLES[i].role) != i) return false;
	}
	return true;
}
static_assert(inOrder(), "roleInfo() finds a role by its number");

Rgb defaultColor(Role role, bool dark) noexcept {
	const auto& info = roleInfo(role);
	return dark ? info.dark : info.light;
}

} // unnamed namespace

const std::array<RoleInfo, ROLE_COUNT>& paletteRoles() noexcept { return ROLES; }

const RoleInfo& roleInfo(Role role) noexcept { return ROLES[static_cast<std::size_t>(role)]; }

Palette::Palette() {
	for(const auto& info : ROLES) {
		light[static_cast<std::size_t>(info.role)] = info.light;
		dark[static_cast<std::size_t>(info.role)] = info.dark;
	}
}

std::string Palette::keyOf(Role role, bool dark) {
	return std::string(dark ? "palette_dark_" : "palette_light_") + roleInfo(role).key;
}

void Palette::load() {
	*this = Palette();
	for(const auto& info : ROLES) {
		for(const bool forDark : { false, true }) {
			Rgb color = 0;
			if(decode(host::getInt(keyOf(info.role, forDark)), color)) {
				(forDark ? dark : light)[static_cast<std::size_t>(info.role)] = color;
			}
		}
	}
}

Rgb Palette::get(Role role, bool forDark) const noexcept {
	return (forDark ? dark : light)[static_cast<std::size_t>(role)];
}

void Palette::set(Role role, bool forDark, Rgb color) {
	color &= 0xffffff;
	(forDark ? dark : light)[static_cast<std::size_t>(role)] = color;
	if(color == defaultColor(role, forDark)) {
		host::removeValue(keyOf(role, forDark));
	} else {
		host::setInt(keyOf(role, forDark), encode(color));
	}
}

void Palette::reset(Role role, bool forDark) { set(role, forDark, defaultColor(role, forDark)); }

void Palette::reset(bool forDark) {
	for(const auto& info : ROLES) reset(info.role, forDark);
}

} // namespace protocol_analyzer
