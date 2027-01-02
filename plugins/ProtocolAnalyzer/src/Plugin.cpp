/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * Protocol Analyzer, a DCAPI2 plugin.
 *
 * Threads:
 *   - The observers run one at a time on the thread that the host has for the plugin. They put what they see in the queue of the engine.
 *   - The engine analyzes it, and writes the log, on a thread of its own.
 *   - The window is on the thread that QtRuntime finds for it: the interface thread of a program made with the same Qt, or a thread
 *     of its own. Only tasks given to QtRuntime touch it.
 *   - Menu items and the /raw command are called on the interface thread of the program.
 *
 * What the plugin asks for (info.xml has the same list):
 *   net.tap       see the protocol traffic. net.tap.credentials is deliberately not asked for: the host takes passwords and private
 *                 IDs out before the plugin sees them, and the inspector says so.
 *   hub.read      turn the IDs of hubs, users and connections into names.
 *   hub.control   /raw sends a line to the hub.
 *   ui.menu       the items in the Plugins menu.
 *   ui.notify     what became of /raw.
 * Without net.tap there is nothing to do. Each of the others costs its feature, and nothing else.
 */

#include "AnalyzerWindow.h"
#include "CaptureBuilder.h"
#include "CaptureEngine.h"
#include "HostBridge.h"
#include "ProtocolDefinitions.h"
#include "QtRuntime.h"
#include "Settings.h"
#include "TextConv.h"
#include "Version.h"

#include <dcapi2.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using namespace protocol_analyzer;

constexpr std::size_t MAX_RAW_BYTES = 64 * 1024;
constexpr std::size_t MAX_NAMES = 1024;
constexpr std::size_t MAX_NAME_BYTES = 256;
constexpr auto STOP_PATIENCE = std::chrono::seconds(10);

/**
 * Names for the IDs of hubs and connections, from the host, and remembered. Only the thread of the observers uses it. An
 * ID is never used again, so what is remembered would grow for as long as the program runs: when it is full, it begins anew.
 */
class HostNames final : public PeerNames {
public:
	void attach(const dcapi2::Host& from) { host = from; }

	std::string hubLabel(dcapi2_id id) override {
		if(const auto known = hubs.find(id); known != hubs.end()) return known->second;
		const auto info = host.hub(id);
		if(!info || info->url.empty()) return "Hub #" + std::to_string(id);
		return remember(hubs, id, "Hub <" + clip(info->url) + ">");
	}

	std::string peerLabel(dcapi2_id id) override {
		if(const auto known = peers.find(id); known != peers.end()) return known->second;
		const auto info = host.peer(id);
		if(!info) return "Peer #" + std::to_string(id);
		const auto user = info->user ? host.user(info->user) : std::nullopt;
		// (Who it is can turn out later, so this is not remembered.)
		if(!user || user->nick.empty()) return "User [unknown]";
		return remember(peers, id, "User " + clip(user->nick) + (user->hub_url.empty() ? std::string() : " <" + clip(user->hub_url) + ">"));
	}

	void forgetHub(dcapi2_id id) { hubs.erase(id); }

private:
	using Names = std::unordered_map<dcapi2_id, std::string>;

	static std::string clip(const std::string& value) { return sanitizeDisplayText(value, MAX_NAME_BYTES); }

	static const std::string& remember(Names& names, dcapi2_id id, std::string label) {
		if(names.size() >= MAX_NAMES) names.clear();
		return names[id] = std::move(label);
	}

	dcapi2::Host host;
	Names hubs, peers;
};

/** What the window works with. It is on its own because a window that cannot be closed in time keeps it for as long as it lives. */
struct Core {
	explicit Core(const std::string& dataDir) : settings(dataDir) { }

	// Used by start(), and then by the thread of the window alone.
	Settings settings;
	CaptureEngine engine;
	QtRuntime runtime;
	AnalyzerWindow* window = nullptr;
};

class AnalyzerPlugin final : public dcapi2::Plugin {
public:
	// (stop() has done this already, unless start() ended with an exception.)
	~AnalyzerPlugin() override { release(); }

	dcapi2_status start(dcapi2::Host& given) override {
		hostHandle = &given;
		const auto info = given.info();
		if(!info) return DCAPI2_E_FAIL;
		host::attach(given);
		names.attach(given);
		loadDefinitions(info->install_dir, info->locale);

		core = std::make_shared<Core>(info->data_dir);
		auto& settings = core->settings;
		settings.load();
		core->engine.configure(settings.capture());
		openAtStart = settings.windowOpen();
		// (It was stored on another system, or by hand.)
		if(const auto problem = settings.logProblem(); !problem.empty()) host::logWarning("the log file of the settings is not used: " + problem);

		registerRaw();
		if(!(info->flags & DCAPI2_HOSTF_UI) && settings.logPath().empty()) {
			host::logWarning("this program has no windows and no log file is set, so nothing is captured");
			return DCAPI2_OK;
		}

		dcapi2_observe_opts options {};
		options.size = sizeof(options);
		options.max_payload = static_cast<uint32_t>(MAX_CAPTURE_MESSAGE_BYTES);
		for(const auto event : { DCAPI2_EV_NET_HUB_IN, DCAPI2_EV_NET_HUB_OUT, DCAPI2_EV_NET_PEER_IN, DCAPI2_EV_NET_PEER_OUT,
			DCAPI2_EV_NET_UDP_IN, DCAPI2_EV_NET_UDP_OUT })
		{
			dcapi2_status status = DCAPI2_OK;
			// (The form without a type, because a loss of events is told here.)
			auto subscription = given.observe(event, [this](int32_t received, const void* payload) { onNetwork(received, payload); }, &options, &status);
			if(!subscription) {
				host::logError(std::string("cannot see the protocol traffic (") + dcapi2::status_name(status) +
					"); allow net.tap for this plugin on the Plugins page");
				release();
				return status == DCAPI2_OK ? DCAPI2_E_FAIL : status;
			}
			subscriptions.push_back(std::move(subscription));
		}
		for(const auto event : { DCAPI2_EV_HUB_ONLINE, DCAPI2_EV_HUB_OFFLINE }) {
			subscriptions.push_back(given.observe<dcapi2_hub_info>(event, [this](const dcapi2_hub_info& hub) { names.forgetHub(hub.id); }));
		}
		core->engine.start([this] {
			core->runtime.post([kept = core.get()] { if(kept->window) kept->window->takeNews(); });
		});

		if(info->flags & DCAPI2_HOSTF_UI) {
			subscriptions.push_back(given.observe<dcapi2_ui_event>(DCAPI2_EV_UI_READY, [this](const dcapi2_ui_event&) {
				if(openAtStart) inWindow([](AnalyzerWindow& window) { window.reveal(false); });
			}));
			addMenu("Protocol Analyzer: show window", [this] { inWindow([](AnalyzerWindow& window) { window.reveal(true); }); });
			addMenu("Protocol Analyzer: hide window", [this] { inWindow([](AnalyzerWindow& window) { window.dismiss(); }); });
			addMenu("Protocol Analyzer: preferences", [this] { inWindow([](AnalyzerWindow& window) { window.openPreferences(); }); });
		}
		return DCAPI2_OK;
	}

	void stop() override { release(); }

private:
	/** Give everything back. The host has revoked its callbacks already, or there have been none yet. */
	void release() noexcept {
		subscriptions.clear();
		items.clear();
		raw.reset();
		// The host answers no calls from here on.
		host::detach();
		if(!core) return;
		core->engine.stop();
		// (The task has the core too: if the window does not go in time, the core stays with it.)
		core->runtime.stop([kept = core] { delete std::exchange(kept->window, nullptr); }, STOP_PATIENCE);
		core.reset();
	}

	void loadDefinitions(const std::string& folder, const std::string& locale) {
		resetProtocolDefinitions();
		ProtocolDefinitionLoadResult result;
		if(folder.empty()) {
			result.error = "the program did not say where the plugin is installed";
		} else {
			try {
				result = loadProtocolDefinitions(std::filesystem::u8path(folder) / "protocol-definitions.xml", locale);
			} catch(const std::exception& error) {
				result.error = error.what();
			}
		}
		if(result.loaded) {
			host::logInfo("read " + std::to_string(result.commands) + " commands, " + std::to_string(result.features) + " features and " +
				std::to_string(result.fields) + " fields from protocol-definitions.xml (" + result.language + ")");
		} else {
			host::logWarning("could not read protocol-definitions.xml, so the definitions inside the plugin are used: " + result.error);
		}
	}

	// ---- the thread of the observers

	void onNetwork(int32_t event, const void* payload) {
		if(event == DCAPI2_EV_DROPPED) {
			// Each observer can be told of the same loss. The total is the plugin's, so only what is new in it counts.
			const auto* loss = static_cast<const dcapi2_dropped_event*>(payload);
			if(!DCAPI2_HAS(loss, dcapi2_dropped_event, total) || loss->total <= lossSeen) return;
			core->engine.addHostDrops(loss->total - std::exchange(lossSeen, loss->total));
			return;
		}
		CaptureEvent captured;
		if(isNetworkEvent(event) && buildCaptureEvent(event, *static_cast<const dcapi2_net_event*>(payload), names, captured)) {
			core->engine.write(std::move(captured));
		}
	}

	// ---- the window

	void addMenu(const char* label, std::function<void ()> action) {
		items.push_back(hostHandle->menu_add(DCAPI2_MENU_PLUGINS, label, [action = std::move(action)](const dcapi2_menu_ctx&) { action(); }));
	}

	/** Do something with the window, on its thread. It is made the first time. */
	void inWindow(std::function<void (AnalyzerWindow&)> task) {
		{
			std::lock_guard<std::mutex> lock(windowMutex);
			if(core->runtime.mode() == QtRuntime::Mode::None) {
				std::string error;
				if(!core->runtime.start(error)) {
					host::logWarning("there is no window: " + error);
					return;
				}
			}
		}
		const bool own = core->runtime.mode() == QtRuntime::Mode::Own;
		core->runtime.post([kept = core.get(), own, task = std::move(task)] {
			try {
				if(!kept->window) kept->window = new AnalyzerWindow(kept->settings, kept->engine, own);
				task(*kept->window);
			} catch(const std::exception& error) {
				host::logError(std::string("the window failed: ") + error.what());
			}
		});
	}

	// ---- /raw

	void registerRaw() {
		dcapi2_status status = DCAPI2_OK;
		raw = hostHandle->command("raw", "<protocol line> - send one ADC or NMDC line to this hub as it is (without the end of the line)",
			[this](const dcapi2_command_ctx& ctx) { onRaw(ctx); }, &status);
		if(!raw) host::logWarning(std::string("there is no /raw command: ") + dcapi2::status_name(status));
	}

	void tell(const std::string& text) {
		host::logInfo(text);
		// (Whether or not it may: the log has it.)
		(void)hostHandle->notify("Protocol Analyzer", text);
	}

	void onRaw(const dcapi2_command_ctx& ctx) {
		if(!ctx.hub) return tell("/raw sends to the hub in whose window it is typed.");
		const std::string line(dcapi2::view(ctx.args));
		if(line.find_first_not_of(" \t") == std::string::npos) return tell("/raw needs a protocol line to send.");
		if(line.size() > MAX_RAW_BYTES) return tell("This protocol line is too long to send.");
		if(std::any_of(line.begin(), line.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; })) {
			return tell("A line for /raw cannot have control characters or line breaks in it.");
		}
		// The host adds the end of the line. With NMDC that is a '|', so one inside would begin a second command.
		if(line.find('|') != std::string::npos) {
			const auto hub = hostHandle->hub(ctx.hub);
			if(!hub || hub->protocol != DCAPI2_PROTO_ADC) return tell("An NMDC line for /raw cannot have a '|' in it: it would end there, and another one would begin.");
		}
		switch(const auto status = hostHandle->hub_send_raw(ctx.hub, line)) {
		case DCAPI2_OK:
			// (Not what was sent: it can have a password in it.)
			host::logInfo("/raw sent " + std::to_string(line.size()) + " bytes");
			break;
		case DCAPI2_E_DENIED: tell("/raw cannot send: allow hub.control for this plugin on the Plugins page."); break;
		case DCAPI2_E_LIMIT: tell("Too many lines were sent in the last second. Try again."); break;
		case DCAPI2_E_STALE: tell("This hub is not connected any more."); break;
		default: tell(std::string("/raw could not send the line: ") + dcapi2::status_name(status)); break;
		}
	}

	dcapi2::Host* hostHandle = nullptr;
	HostNames names;
	std::shared_ptr<Core> core;
	// The first use of the window can come from the observers and from the menu.
	std::mutex windowMutex;
	bool openAtStart = false;
	uint64_t lossSeen = 0;

	std::vector<dcapi2::Subscription> subscriptions;
	std::vector<dcapi2::MenuItem> items;
	dcapi2::Command raw;
};

} // unnamed namespace

DCAPI2_PLUGIN(AnalyzerPlugin, "{b6bbc82c-dadf-447d-94c2-c1bc274e2e76}", "Protocol Analyzer", protocol_analyzer::VERSION,
	DCAPI2_CAP_NET_TAP | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_HUB_CONTROL | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_NOTIFY,
	0)
