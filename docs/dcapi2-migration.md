# Moving a plugin from ABI 8 (.dcext) to DCAPI2 (.dcext2)

This is for the author of a plugin written for the old DC++ plugin API (ABI 8, `PluginDefs.h`, `pluginInit`, `.dcext`). DCAPI2 is its
replacement in NoxDC++. **There is no compatibility layer**: the old header, the old interfaces and the old package format are gone, so
a plugin has to be ported and rebuilt. Read `dcapi2-guide.md` for how DCAPI2 works; this document says where each piece of the old API went.

Contents: [1 What changed, in short](#1-what-changed-in-short) - [2 Steps](#2-steps) - [3 Entry points](#3-entry-points-and-lifecycle) -
[4 Hooks and events](#4-hooks-and-events) - [5 Functions](#5-functions-and-interfaces) - [6 Data](#6-data-pointers-became-ids-and-copies) -
[7 Settings](#7-settings) - [8 The interface](#8-the-user-interface) - [9 Packaging](#9-packaging) - [10 Behavior that differs](#10-behavior-that-differs) -
[11 An example](#11-an-example) - [12 The plugins of this workspace](#12-the-plugins-of-this-workspace)

## 1. What changed, in short

| ABI 8 | DCAPI2 |
| --- | --- |
| One entry point `pluginInit`, then a `main(state, core, data)` call per state | Three exports: `describe`, `start`, `stop` |
| Interfaces found by GUID string, with versions, that the plugin copies and releases | One function table, every call takes the plugin's session; optional features by name (`extension`) |
| Hooks: a callback with raw `void*` arguments, run under the host's locks | Events: **observers** (asynchronous, on the plugin's own thread, bounded queue) and **interceptors** (synchronous, may change the event) |
| Objects handed out as pointers you must `copy` and `release` | IDs (`dcapi2_id`) that go stale safely, and packed records that you copy out of a buffer |
| Every plugin can do everything, and read every setting of the program | Capabilities the user grants at install; no access to the program's settings |
| Settings through `set_cfg` / `get_cfg` by GUID, with a magic `CoreSetup` | Settings declared in the manifest (the program draws the dialog) and `cfg_get_*` / `cfg_set_*` for the plugin's own values |
| `__stdcall` on Windows, x86 and x64 | One C calling convention; x64 and arm64 only |
| `.dcext` zip, `dcext` manifest, files go anywhere | `.dcext2` zip, `dcext2` manifest, hash pinned, user confirms before anything runs |
| Plugin code runs at install time ("ON_INSTALL") | Nothing of the plugin runs until the user has agreed |

What stays: the idea of a plugin that watches chat, hubs, the queue and the network; commands in chat; settings; a way to notify; HTTP downloads.

## 2. Steps

1. **Take the new header** (`dcapi2.h`, or the SDK with `dcapi2.hpp`) and drop `PluginDefs.h`. A C++ plugin should use `dcapi2.hpp`: it supplies the three exports.
2. **Generate a manifest** (`info.xml`) for the new format: keep the UUID, name and author, set the version as `1.2.3` (numbers only), `ApiVersion` `2.0`, list the
   **capabilities** the plugin needs (section 5 tells which call needs which), the HTTP hosts it downloads from, and the settings it has.
3. **Replace `pluginInit` and `main`** by `describe`, `start` and `stop` (section 3).
4. **Replace hooks by events** (section 4) and think about each: does the plugin need to change the event (an interceptor) or only see it (an observer)?
   Most plugins only watch.
5. **Replace interface calls by host calls** (section 5), and pointers by IDs (section 6).
6. **Move settings** into the manifest (section 7).
7. **Pack** with `dcext2-pack.py`, install it, and run it. Check the Plugins page for what the plugin was given, and the system log for what it said.

## 3. Entry points and lifecycle

| ABI 8 | DCAPI2 |
| --- | --- |
| `pluginInit(MetaData*)`: fill name, author, description, web, GUID, dependencies, API version, `double` version | `dcapi2_plugin_describe`: UUID, name, version string, capabilities, flags. The rest (author, description, web, dependencies) is in the manifest. |
| `ON_INSTALL` | Gone. Install does not run the plugin. Do first-time setup on the first `start` (a `cfg_get_*` that says `NOTFOUND`). |
| `ON_LOAD`, `ON_LOAD_RUNTIME` | `dcapi2_plugin_start` (the same whether the program is starting or the user enables the plugin) |
| `ON_CONFIGURE` | Gone. The program shows a dialog from the manifest's settings, and tells the plugin with `DCAPI2_EV_CONFIG_CHANGED`. Anything more is a menu item of your own. |
| `ON_UNLOAD`, `ON_UNINSTALL` | `dcapi2_plugin_stop` (before the program ends, on disable, on removal and on update). Removing a plugin keeps its data folder and settings. |
| `has_plugin(guid)` | `plugin_running(uuid)`, and `Dependencies` in the manifest (checked when the plugin starts) |
| `host_name()` | `host_info`: name, version, API version, platform, locale, whether there is an interface |

Things that are new, and that a port has to care about:

- `start` runs on a thread of the host and **must return**. Threads of the plugin's own are fine, but give them back in `stop`.
- After `stop` returns, the host guarantees that no callback is running or will run. You no longer need the "drain" and `wait_idle` code of ABI 8 plugins.
- The library stays mapped after `stop` unless you set `DCAPI2_PLUGIN_UNLOAD_SAFE` (only when no thread, hook or static state of the plugin outlives `stop`).
- `DllMain` and static initializers run when the library is loaded, **before** the user has a say in anything the plugin does: keep them empty.
- Open log tabs from the `DCAPI2_EV_UI_READY` observer, not from `start`.

## 4. Hooks and events

All 30 hooks of ABI 8 and what they became. "Observe" is `host->observe` with the capability shown; "intercept" is `host->intercept`, which needs the
capability of the intercepting kind.

| ABI 8 hook | DCAPI2 | Notes |
| --- | --- | --- |
| `HOOK_CHAT_IN` | `CHAT_IN` | observe `chat.read`, intercept `chat.intercept` |
| `HOOK_CHAT_OUT` | `CHAT_OUT` | |
| `HOOK_CHAT_PM_IN` | `PM_IN` | |
| `HOOK_CHAT_PM_OUT` | `PM_OUT` | |
| `HOOK_TIMER_SECOND`, `HOOK_TIMER_MINUTE` | `TIMER_SECOND`, `TIMER_MINUTE` | no capability; the payload says the tick and the time |
| `HOOK_HUB_ONLINE`, `HOOK_HUB_OFFLINE` | `HUB_ONLINE`, `HUB_OFFLINE` | `hub.read`; a packed record instead of a pointer |
| `HOOK_USER_ONLINE`, `HOOK_USER_OFFLINE` | `USER_ONLINE`, `USER_OFFLINE` | `hub.read` |
| `HOOK_NETWORK_HUB_IN`, `HOOK_NETWORK_HUB_OUT` | `NET_HUB_IN`, `NET_HUB_OUT` | observe `net.tap` (credentials removed), intercept `net.intercept`; the payload has a length, and no hook sees a line twice |
| `HOOK_NETWORK_CONN_IN`, `HOOK_NETWORK_CONN_OUT` | `NET_PEER_IN`, `NET_PEER_OUT` | the connection is an ID; its user is `peer_info` |
| `HOOK_NETWORK_UDP_IN`, `HOOK_NETWORK_UDP_OUT` and the `...2` pair | `NET_UDP_IN`, `NET_UDP_OUT` | one event per datagram, with its length (the second, length-aware pair is the only kind now) |
| `HOOK_QUEUE_ADDED`, `_MOVED`, `_REMOVED`, `_FINISHED` | `QUEUE_ADDED`, `QUEUE_MOVED`, `QUEUE_REMOVED`, `QUEUE_FINISHED` | `queue.read`; an item is named by its target path |
| `HOOK_UI_CREATED` | `UI_READY` | a state, not a moment: a plugin that starts later is told at once. The flags say which native extension exists |
| `HOOK_UI_CHAT_TAGS`, `HOOK_UI_CHAT_DISPLAY` | `CHAT_DECORATE` | intercept `chat.intercept`; the plugin adds styles, links and plain-text replacements from a closed list. No markup of its own |
| `HOOK_UI_CHAT_COMMAND`, `HOOK_UI_CHAT_COMMAND_PM` | `register_command` | one registration for hub windows and private chats; the context says which |
| `HOOK_DATAACESSOR_HTTP_RESOURCE_NOTIFICATION`, `..._FAILED`, `..._STREAM` | `http_get` with a `done` callback | no more broadcast of every URL to every plugin, and no streaming (save to a file instead) |
| (none) | `CONFIG_CHANGED` | new: the user changed one of the plugin's settings |
| (none) | `DROPPED` | new: events were lost because the plugin was too slow |

Timing differs, and matters: an observer runs **after** the event has happened, later and on another thread. A plugin that needs to see a line **before**
the program acts on it (to drop it or change it) must intercept. Interceptors run on the thread that produced the event, in the order of the Plugins page, and
must be quick. For a line that the program sends (`NET_HUB_OUT`, `NET_PEER_OUT`) that thread can be inside the program's list of hubs, so an interceptor must
not wait for another thread.

The `bBreak` of a hook ("do not call the others") is `DCAPI2_CONSUME` of an interceptor. `*bBreak` on an observer has no meaning any more.

## 5. Functions and interfaces

| ABI 8 | DCAPI2 | Capability |
| --- | --- | --- |
| `DCCore`: `register_interface`, `query_interface`, `release_interface` | Gone: one table, and `extension(name, min_version)` for the optional ones. Plugin-to-plugin services are not part of 2.0 | |
| `DCHooks`: `create_hook`, `destroy_hook`, `run_hook` | Gone (a plugin's own hooks for others to bind) | |
| `bind_hook`, `release_hook`, `DCHooks2::wait_idle` | `observe`, `intercept`, `unsubscribe`; the host keeps the callbacks quiet when the plugin stops | per event |
| `DCConfig`: `get_path`, `get_install_path` | `host_info.data_dir` (a folder to write to) and `install_dir` (where the files are) | |
| `set_cfg`, `get_cfg`, `DCConfig2::get_cfg` | `cfg_set_str/i64/bool`, `cfg_get_str/i64/bool`, `cfg_remove`; typed, presence-aware, no GUID, **no `CoreSetup`** | |
| `get_language` | `host_info.locale` | |
| `copy`, `release` of any object | Gone: IDs and buffers | |
| `DCLog::log` | `log(level, text)` (the program's system log, with the plugin's name); a log tab for more | |
| `DCConnection::send_udp_data` | `udp_send(ip, port, data)` | `net.udp.send` |
| `DCConnection::send_protocol_cmd` | `peer_send(peer, line)` | `net.intercept` |
| `DCConnection::terminate_conn` | `peer_close(peer, graceless)` | `net.intercept` |
| `DCConnection::get_user` | `peer_info(peer)` (its `user` is an ID) | `net.tap` |
| `DCHub::add_hub(url, nick, password)` | `hub_connect(url, nick)`: asynchronous, no password (a favorite hub entry supplies it) | `hub.control` |
| `DCHub::find_hub`, `copy`, `release` | `hub_find(url)`, `hub_list`, `hub_info(id)` | `hub.read` |
| `DCHub::remove_hub` | `hub_close(hub)` (turns auto-reconnect off) | `hub.control` |
| `DCHub::emulate_protocol_cmd`, `send_protocol_cmd` | `hub_emulate`, `hub_send_raw` (one line) | `hub.control` |
| `DCHub::send_message` | `chat_send(hub, text, flags)` | `chat.write` |
| `DCHub::local_message` | `chat_local(hub, text, kind)` | `chat.write` |
| `DCHub::send_private_message` | `pm_send(user, text, flags)` | `chat.write` |
| `DCHub::find_user`, `copy_user`, `release_user` | `user_find(cid, hub_url)`, `user_info(id)` | `hub.read` |
| `DCQueue::add_list` | `queue_add_list(user, flags)` | `queue.write` |
| `DCQueue::add_download` | `queue_add_file(tth, size, target)` (a zero root hash is refused) | `queue.write` |
| `DCQueue::find_download`, `copy`, `release` | `queue_info(target)` | `queue.read` |
| `DCQueue::remove_download` | `queue_remove(target)` | `queue.write` |
| `DCQueue::set_priority`, `pause` | `queue_set_priority(target, 0..5)`, `queue_pause(target, &paused)` | `queue.write` |
| `DCUtils`, `DCUtils2` | Gone from the host. `dcapi2.hpp` has the UTF-8 helpers; Base32 and the rest belong in your own code | |
| `DCTagger` (three functions) | `CHAT_DECORATE` interceptor with `style`, `link`, `replace_range` | `chat.intercept` |
| `DCUI::add_command`, `remove_command` | `menu_add`, `menu_remove` (`dcapi2.ui`); chat commands are `register_command` | `ui.menu` |
| `DCUI::play_sound`, `notify` | `play_sound`, `notify` (`dcapi2.ui`) | `ui.notify` |
| `DCDataAccess::get_http_resource` | `http_get(request)`, `http_cancel(id)` | `http` |
| (the `HWND` of the main window, from `HOOK_UI_CREATED`) | `dcapi2.ui.win32`: `main_window`, `post` | `ui.native` |
| (Statistics: the plugin read `CoreSetup` for share size and speeds) | `core_stats` | `core.stats` |

## 6. Data: pointers became IDs and copies

- A **hub**, **user**, **peer connection** or **queue item** is no longer a pointer you must copy to keep. Hold on to its ID (`dcapi2_id`) and ask for the details
  with `hub_info`, `user_info`, `peer_info` or `queue_info`, which fill a buffer you supply. An ID of something that is gone answers `DCAPI2_E_STALE`.
- To remember a **user** across sessions, keep the CID and the hub address, and ask `user_find` again.
- Queue items are named by their **target path**, as the user sees them. A moved item is a `QUEUE_MOVED` event with both paths.
- Strings come as `{pointer, length}` in UTF-8, valid only while the callback runs; copy what you keep. A string you pass in does not need a terminator.
- The `isManaged` flag and the `release_*` calls are gone. There is nothing to free.
- A user of an ADC hub is also known by the session ID (`sid`); NMDC has none (0).

## 7. Settings

- The old way: `set_cfg(guid, "key", value)` and `get_cfg(guid, "key", type)`, with the program's `CoreSetup` as a back door to every setting of the program,
  including secrets. **That back door is closed.** A plugin that read a program setting has to get it another way: from the user, as a setting of its own, or
  from `core_stats` for the numbers it exposes.
- The new way: declare the settings in the manifest. The Plugins page > Settings... shows a dialog with a field for each (check box, number with a range,
  text, list of choices, path, password), checks what is typed, and stores it; the plugin reads it with `cfg_get_*` and is told with `CONFIG_CHANGED`.
- Keys are 1 to 64 characters of `a-z 0-9 _ . -`. A key with other characters used to break the registry file; it is now refused with `DCAPI2_E_ARG`.
- Reading a value that is not set says `DCAPI2_E_NOTFOUND`: an empty string and a zero are real values.
- Settings are stored in `PluginSettings/<UUID>.xml` of the profile, and the registry of plugins in `Plugins2.xml`. The old `Plugins.xml` and `Plugins/` folder are not read.
  Move a plugin's old values yourself on its first start if they matter (read them from the old file, write them with `cfg_set_*`).

## 8. The user interface

- A plugin no longer talks to the Windows controls of the program. There are **menu items** (Plugins menu, hub window, user), **log tabs**, **notifications** and **sounds**
  (`dcapi2.ui`), the settings dialog from the manifest, and `dcapi2.ui.win32` for a plugin that really needs the main window (the `HWND`, and `post` to run code
  on the interface thread). Windows of your own are a plugin's own business, as before.
- Everything that is interface is optional: in the daemon (`noxdcppd`) and on a host without the extension, the calls fail with `DCAPI2_E_UNSUPPORTED` and the plugin
  carries on. In the manifest `Ui` says `none`, `optional` or `required`.
- The program shows the plugin's name with what it opens: "Plugin: title" for a tab, "Plugin: title" for a notification, a submenu per plugin when several have items.
- On Linux the same menus, tabs, notices and settings dialogs exist (Qt interface). There is no native window extension there yet.
- The Plugins page installs from a package only; there is no repository, and the old "Plugin repository" link and menu item are gone.
- The `.dcext2` file type opens the installer. On Windows the Advanced settings page registers it (and registering it removes an old `.dcext` association of this program).

## 9. Packaging

| ABI 8 `info.xml` | DCAPI2 `info.xml` |
| --- | --- |
| root `dcext` | root `dcext2` |
| `ApiVersion` 8 | `ApiVersion` `2.0` (major.minor) |
| `Version` free text | `Version` one to four numbers (`1.2.3`) |
| `Plugin Platform="pe-x86"`, `elf-x86` | gone (x64 and arm64 only): `pe-x64`, `pe-arm64`, `elf-x64`, `elf-arm64` |
| (nothing) | `Capabilities`, `HttpHosts`, `Dependencies`, `Settings`, `Ui` |
| `Files` | `Files`, as before; unlisted files are not installed |

The library must say the same UUID and version in `describe` as the manifest, and may not ask for more capabilities than the manifest lists, or it is not loaded.
`dcext2-pack.py` checks all of that when it builds the package. See `Plugin format (dcext2).txt`.

## 10. Behavior that differs

These are the places where a port can behave differently from the old plugin without a compiler telling it so.

1. **Install source.** Plugins install only from `.dcext2` packages. There is no loose-library load, and no repository.
2. **Consent.** The user sees the abilities, can refuse any, and what is refused is denied at the call (`DCAPI2_E_DENIED`). A plugin has to cope with a refusal.
3. **Observers see the original event**, before the interceptors act on it, and later. Messages the plugin sends through the API (`chat_send`, `pm_send`, `hub_send_raw`,
   `peer_send`, `udp_send`) skip the interceptors (no loops), but observers see them.
4. **Subscriptions** made during `start` begin to deliver when `start` returns `DCAPI2_OK`.
5. **Views** (`log_open`) only once the plugin is Running: use `UI_READY`.
6. **Commands.** A plugin cannot override a built-in command (`DCAPI2_E_EXISTS`); two plugins cannot share a name.
7. **`hub_connect`** is asynchronous (the ID is 0; the hub appears as `HUB_ONLINE`), and takes no password. **`hub_close`** is "auto-reconnect off and disconnect".
8. **`queue_add_file`** goes through the same path as a magnet link; a root hash of all zeros is refused. A target is an absolute path inside the download folder, or
   a path relative to it (a plugin cannot read where the folder is); a path that leaves the folder through `..` or a link is refused. The calls that send and the
   calls that add to the queue have rates (100 sends a second, 100 additions in 10 seconds, 20 hubs opened in 10 seconds): past them a call returns `DCAPI2_E_LIMIT`.
   `hub_emulate` takes the bytes of one line, as the hub sends it, returns at once and the line is handled on the hub's own thread a moment later.
9. **UDP** goes only to public IP addresses given as numbers; **`peer_send`** is refused on connections of Private Send.
10. **HTTP** is HTTPS only, to the hosts the manifest lists, port 443, redirects within the same origin; no streaming (use `save_path`, which writes the file through a
    temporary and replaces the old one only on success); at most 4 requests per plugin.
11. **Credentials** are removed from what a plugin without `net.tap.credentials` sees (the hub password, the private ID and the key of encrypted search results). Such a plugin
    cannot intercept a line that carries them.
12. **Settings of the program** are not readable. See section 7.
13. **Dependencies** are checked when a plugin starts, not afterwards: a plugin that another one depends on can be disabled while the dependent one runs.
14. **Updating** a plugin whose library is still mapped stores the new files and takes effect after a restart; the Plugins page says so. An update whose binary changed asks again.
15. **A plugin that crashed the program** while loading, or in its first 15 seconds, is turned off at the next start (Quarantined) until the user enables it.
16. **Notifications** show "Plugin: title"; **log tabs** are named "Plugin: title".
17. **Removing a plugin** keeps its data folder and its settings; installing it again finds them.
18. **Capabilities are not a sandbox.** A native plugin can still do anything the user can. For code you do not trust, use the web API, which runs outside the program.
19. **Limits** exist on everything (see the guide's table). A plugin that was fast and sloppy about queues, tabs or HTTP requests meets `DCAPI2_E_LIMIT`.

## 11. An example

A plugin that answers `/hello` and counts public chat messages.

ABI 8 (outline):

```cpp
extern "C" DCEXP Bool DCAPI pluginInit(MetaData* info) {
    info->name = "Hello"; info->author = "me"; info->guid = "{...}"; info->version = 1.0; info->apiVersion = DCAPI_CORE_VER;
    return True;
}
Bool DCAPI main(PluginState state, DCCore* core, dcptr_t) {
    if(state == ON_LOAD) {
        hooks = (DCHooks*)core->query_interface(DCINTF_HOOKS, DCINTF_HOOKS_VER);
        hub   = (DCHub*)core->query_interface(DCINTF_DCPP_HUBS, DCINTF_DCPP_HUBS_VER);
        hooks->bind_hook(HOOK_UI_CHAT_COMMAND, onCommand, nullptr);
        hooks->bind_hook(HOOK_CHAT_IN, onChat, nullptr);
    }
    return True;
}
Bool DCAPI onCommand(dcptr_t hubObj, dcptr_t data, dcptr_t, Bool* bBreak) {
    auto* h = (HubData*)hubObj; auto* c = (CommandData*)data;
    if(strcmp(c->command, "hello") == 0) { hub->local_message(h, "Hello!", MSG_CLIENT); *bBreak = True; return True; }
    return False;
}
```

DCAPI2, with `dcapi2.hpp`:

```cpp
#include <dcapi2.hpp>
#include <atomic>

class Hello : public dcapi2::Plugin {
public:
    dcapi2_status start(dcapi2::Host& host) override {
        host_ = &host;
        command_ = host.command("hello", "Say hello", [this](const dcapi2_command_ctx& ctx) {
            host_->chat_local(ctx.hub, "Hello!");
        });
        chat_ = host.observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, [this](const dcapi2_chat_event&) { ++count_; });
        return DCAPI2_OK;
    }
private:
    dcapi2::Host* host_ = nullptr;
    std::atomic<uint64_t> count_ { 0 };
    dcapi2::Command command_;
    dcapi2::Subscription chat_;
};

DCAPI2_PLUGIN(Hello, "{3f5c1b78-6a2e-4d49-9a1f-8c2b7e5d0a14}", "Hello", "1.0.0",
    DCAPI2_CAP_CHAT_READ | DCAPI2_CAP_CHAT_WRITE, 0)
```

and an `info.xml` that lists `chat.read` and `chat.write`. No `bBreak`, no interface lookups, no release: the command and the subscription take themselves
away when the plugin stops. The complete example, with menus, a log tab and settings, is in `examples/hello` of the SDK.

## 12. The plugins of this workspace

Notes from the audit (`plugin-api-audit-2026-12-21.md`, section 9). None of them has been ported yet; the order is by size.

| Plugin | Work |
| --- | --- |
| Media player (`/np` style commands) | Three `register_command`s, replies by ID, `notify`, the settings page from the manifest instead of a dialog with an `HWND`, `pe-x64` and `pe-arm64`. The smallest: it proves commands, settings and install. A Linux (MPRIS) version is natural. |
| StatsGenerator | Observers instead of hooks, `core.stats` instead of `CoreSetup`; its server should bind to loopback by default and use a token, or move to the web API. |
| Protocol Analyzer | `net.tap` observers (no header correlation: the event carries channel, protocol, peer and hub), request-based HTTP, commands, `UI_READY`, `dcapi2.ui.win32` for its window, and it must start without an interface. The engine and the window code (most of its 10,000 lines) stay as they are; a Qt view for Linux is new work. |
| DevPlugin family | The SDK template and `dcext2-pack.py` replace `DevPluginBuilder`. One SDK, no copies. |
