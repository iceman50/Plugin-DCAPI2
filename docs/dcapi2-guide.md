# DCAPI2: writing a plugin

DCAPI2 is a plugin API for Direct Connect clients (version 2.0), and `.dcext2` is the package a plugin is installed from. This guide
describes what a plugin can do, how it runs, and the rules that hold for every call. The exact declarations are in
`dcapi2.h`; the C++ helpers are in `dcapi2.hpp`; the package format is in `Plugin format (dcext2).txt`. To start with
a working example, read the README of the SDK (`README.md`). To move a plugin
from the old API (ABI 8), read `dcapi2-migration.md`.

Contents: [1 What a plugin is](#1-what-a-plugin-is) - [2 Lifecycle](#2-lifecycle) - [3 Rules of every call](#3-rules-of-every-call) -
[4 Capabilities](#4-capabilities) - [5 Events](#5-events) - [6 Commands](#6-commands) - [7 Settings](#7-settings) -
[8 Hubs, users and chat](#8-hubs-users-and-chat) - [9 Peer connections and UDP](#9-peer-connections-and-udp) -
[10 The download queue](#10-the-download-queue) - [11 HTTP](#11-http) - [12 Statistics and host information](#12-statistics-and-host-information) -
[13 The user interface](#13-the-user-interface) - [14 Security model](#14-security-model) - [15 Limits](#15-limits) -
[16 Versions and compatibility](#16-versions-and-compatibility) - [17 The C++ helpers](#17-the-c-helpers) - [18 Linux and the daemon](#18-linux-and-the-daemon) -
[19 Publishing a plugin](#19-publishing-a-plugin)

## 1. What a plugin is

A plugin is a shared library (a DLL on Windows, a `.so` on Linux) built for 64-bit x86 or arm64. It exports exactly three
functions and nothing else:

```c
dcapi2_status dcapi2_plugin_describe(dcapi2_plugin_desc* out);                       /* what it is, what it asks for */
dcapi2_status dcapi2_plugin_start(dcapi2_session* session, const dcapi2_host* host); /* subscribe, register, begin */
void          dcapi2_plugin_stop(dcapi2_session* session);                           /* let go of its own resources */
```

The host exports nothing. Everything the plugin does goes through the `dcapi2_host` table it is handed in `start`, and every
call in that table takes the plugin's `dcapi2_session*` as its first argument. The session is how the host knows which plugin
is calling: it selects the plugin's capabilities, its settings, its limits and the things it registered.

The plugin is shipped as a `.dcext2` package: a ZIP file with an `info.xml` manifest and the library for each platform. The
user installs it from the file, or from a list of plugins on the web ([section 19](#19-publishing-a-plugin)); the host shows what the plugin asks to be allowed to do
before anything of it runs.

## 2. Lifecycle

| State | Meaning |
| --- | --- |
| Stopped | Not running: disabled, or not started yet. A plugin that is enabled starts when the program starts. |
| Starting | The library is loaded and `start` runs. |
| Running | `start` returned `DCAPI2_OK`. |
| Stopping | The host took everything the plugin registered away and waits for callbacks that are still running. |
| Failed | It could not start (the reason is shown on the Plugins page and logged). |
| Quarantined | The program ended while the plugin was loading or in its first 15 seconds; it is turned off until the user enables it again. |

1. **Install.** The host reads the package without running anything, shows the user the plugin's name, author, description,
   web site, the SHA-256 of the binary, its size, the abilities (capabilities) it asks for and the hosts it wants to reach,
   and asks. The user may uncheck abilities; what is unchecked is not granted. Then the files are copied into the plugin's own
   folder and the SHA-256 of the binary is recorded.
2. **Load.** At every start the host checks that the binary still has the recorded hash, that the plugins it depends on are
   running, and that an interface exists if the manifest says `Ui` is `required`; it writes a marker file, loads the library
   (this is when `DllMain` and static initializers run: keep them empty), and calls `describe`. The API major version must be 2
   and the minor version no newer than the host's; the UUID and the version must be the manifest's; and the capabilities must be
   among the ones the manifest asks for. Otherwise the plugin is refused and shown as Failed with the reason.
3. **`start`.** Subscribe to events, register commands and menu items, read settings, start your own threads if you need them. If
   `start` returns anything but `DCAPI2_OK` the host takes back whatever was registered, and the plugin is Failed. Subscriptions
   made during `start` begin to deliver when `start` returns `DCAPI2_OK`.
4. **Running.** Log views (`log_open`) can be opened only now: use the `DCAPI2_EV_UI_READY` event, which the host also sends at
   once to a plugin that starts after the interface is up.
5. **Stop.** On disable, removal, update or exit the host first revokes everything the session owns (no new callback starts),
   waits up to 5 seconds for callbacks that are running, then calls `stop`. **Disable takes effect at once.** A plugin whose
   callbacks are still running after the wait is not asked to stop: it is shown as Failed (it did not finish its callbacks in
   time, and the program has to be restarted before it can be used again), and its library stays mapped. A plugin that is stopped by a call made inside
   one of its own observers cannot wait for itself; its `stop` is called and its library stays mapped.
6. **Unload.** The library stays mapped until the program ends, unless the plugin declared `DCAPI2_PLUGIN_UNLOAD_SAFE` (no thread
   of its own, no hook or static state the host or the system might still call into after `stop`). Because of that, updating a
   plugin whose library is still mapped stores the new files and takes effect after a restart; the Plugins page says so.

The host keeps a marker file while a plugin loads and for its first 15 seconds. If the program dies in that time (the plugin
crashed it, or something else did), the plugin is Quarantined at the next start rather than crashing the program again.

## 3. Rules of every call

- **Text is UTF-8** and length-delimited: `dcapi2_str { data, len }`. Strings the host hands out are also NUL-terminated, but strings
  handed to the host need not be. `dcapi2_bytes` is the same for binary data. Text a plugin passes in must be valid UTF-8 without
  control characters (tab and line breaks excepted), or the call fails with `DCAPI2_E_ARG`.
- **Nothing is borrowed beyond a call.** A string, byte span or struct that a callback receives is valid until the callback returns;
  copy what you need later.
- **Objects are IDs.** Hubs, users, peer connections, subscriptions, commands, menu items, log views and HTTP requests are named by
  `dcapi2_id` values (0 means none). An ID that no longer names an object gives `DCAPI2_E_STALE`; it never crashes the host. Queue
  items are named by their target path instead.
- **Structs begin with `uint32_t size`.** The caller sets it to the size of the struct it was built with; the callee reads and writes
  no more than that. A newer host can append members without breaking an older plugin, and a plugin built against a newer header
  checks `DCAPI2_HAS(ptr, type, member)` before it uses a member that an older host may not have.
- **Buffers.** Functions that return a packed record (`hub_info`, `user_info`, `peer_info`, `queue_info`) fill a buffer the caller gives
  and set `*needed`. `DCAPI2_E_BUFFER` means the buffer was too small; call again with `*needed` bytes (8-byte aligned). `cfg_get_str`
  writes the value and a terminating NUL; `*needed` includes the NUL.
- **Locks.** Observers, timers, commands, menu callbacks and HTTP completions run with no host lock held, and a callback may call any host
  function. An interceptor runs on the thread that produced the event. For a line that the program sends (`NET_HUB_OUT`, `NET_PEER_OUT`)
  that thread can be inside the program's list of hubs, so an interceptor must be quick and must not wait for another thread (not even one
  of its own that calls the host). A callback must not throw a C++ exception or `longjmp` through the host, and it must not block for long.
- **Threads.** Observers, timers and HTTP completions run on one thread the host owns for the plugin (the dispatcher thread), one
  callback at a time and in order. Interceptors run on the thread that produced the event (a socket thread, or the interface thread):
  keep them quick. Commands and menu callbacks run on the interface thread. Host functions can be called from any thread.
- **Status codes.** Every function returns `DCAPI2_OK` (0) or a negative code:

| Code | Meaning |
| --- | --- |
| `DCAPI2_E_FAIL` (-1) | Unspecified failure. |
| `DCAPI2_E_ARG` (-2) | An argument is invalid (bad key, bad size, text that is not UTF-8, misaligned buffer, ...). |
| `DCAPI2_E_DENIED` (-3) | The plugin does not hold the capability the call needs. |
| `DCAPI2_E_STALE` (-4) | The ID no longer names an object, or never did. |
| `DCAPI2_E_BUFFER` (-5) | The buffer is too small; `*needed` has the size. |
| `DCAPI2_E_LIMIT` (-6) | A limit was reached (subscriptions, requests, queue, value size, rate). |
| `DCAPI2_E_NOTFOUND` (-7) | No such key, hub, user or queue item. |
| `DCAPI2_E_UNSUPPORTED` (-8) | This host does not offer the feature (for example the interface in the daemon). |
| `DCAPI2_E_STATE` (-9) | The plugin is not in a state that allows the call (it is stopping, or not Running yet). |
| `DCAPI2_E_EXISTS` (-10) | The name is taken (a command that another plugin or the program has). |
| `DCAPI2_E_TYPE` (-11) | The stored value has another type than the one asked for. |

## 4. Capabilities

A capability is a kind of thing a plugin may do. The manifest lists the ones the plugin wants; the install dialog shows them with a
description; the user can refuse some; and the host checks at every call. A call without the capability returns
`DCAPI2_E_DENIED` and is counted. The Plugins page shows what each plugin was allowed.

| Capability | Allows |
| --- | --- |
| `chat.read` | Observe public chat and private messages. |
| `chat.write` | Send chat and private messages, and write local messages (`chat_send`, `pm_send`, `chat_local`). |
| `chat.intercept` | Drop, change or decorate chat before it is sent, shown or acted on. |
| `net.tap` | Observe protocol lines and UDP datagrams. Credentials are removed from what is delivered. |
| `net.tap.credentials` | Observe the same traffic without the credentials removed. |
| `net.intercept` | Drop or change protocol traffic, send on peer connections, close them. |
| `net.udp.send` | Send UDP datagrams to public addresses. |
| `hub.read` | List hubs, look up hubs and users, observe hubs and users coming and going. |
| `hub.control` | Connect to and close hubs, send protocol commands to a hub, and emulate one (the program handles a line as if the hub had sent it). |
| `queue.read` | Look at the download queue and observe it. |
| `queue.write` | Add, remove, pause and prioritize downloads. |
| `http` | HTTPS downloads from the hosts the manifest lists. |
| `core.stats` | Read the statistics snapshot (share size, speeds, totals, slots). |
| `ui.menu` | Add menu items. |
| `ui.view` | Open log tabs. |
| `ui.notify` | Show notifications and play sounds. |
| `ui.native` | Get a native handle of the interface (the Windows main window). |

Calls that need no capability: `host_info`, `log`, `extension`, `plugin_running`, the plugin's own settings, `observe` of timers,
`UI_READY` and `CONFIG_CHANGED`, `register_command`, and taking back things it registered.

**Capabilities are consent and an audit trail for well-behaved code. They are not a sandbox.** A native plugin runs with the rights
of the user: it can read files, open sockets and call the operating system, whatever it asked for. The install dialog says so.
Install only plugins you trust; code you do not trust belongs outside the program, for example behind a web API if the program has one.

## 5. Events

Subscribe with `observe` or `intercept`; give back with `unsubscribe`. The events, the struct each delivers, and the capability each needs:

| Event | Payload | Observe | Intercept |
| --- | --- | --- | --- |
| `CHAT_IN`, `CHAT_OUT`, `PM_IN`, `PM_OUT` | `dcapi2_chat_event` | `chat.read` | `chat.intercept` |
| `CHAT_DECORATE` | `dcapi2_decorate_event` | - | `chat.intercept` |
| `NET_HUB_IN`, `NET_HUB_OUT`, `NET_PEER_IN`, `NET_PEER_OUT`, `NET_UDP_IN`, `NET_UDP_OUT` | `dcapi2_net_event` | `net.tap` | `net.intercept` |
| `HUB_ONLINE`, `HUB_OFFLINE` | `dcapi2_hub_info` | `hub.read` | - |
| `USER_ONLINE`, `USER_OFFLINE` | `dcapi2_user_info` | `hub.read` | - |
| `QUEUE_ADDED`, `QUEUE_MOVED`, `QUEUE_REMOVED`, `QUEUE_FINISHED` | `dcapi2_queue_info` | `queue.read` | - |
| `TIMER_SECOND`, `TIMER_MINUTE` | `dcapi2_timer_event` | none | - |
| `UI_READY` | `dcapi2_ui_event` | none | - |
| `CONFIG_CHANGED` | `dcapi2_config_event` | none | - |
| `DROPPED` | `dcapi2_dropped_event` | reported to the observer that lost events (cannot be subscribed to) | - |

**Observers** see an event and cannot change it. The event is copied once into a bounded queue for the plugin and delivered on its
dispatcher thread, so a slow observer never slows a socket or the interface. The queue holds up to 20,000 events or 8 MiB; when it is
full the newest events are dropped and counted. Once the queue has emptied to half, the observer that lost an event is called with
`event == DCAPI2_EV_DROPPED` and a `dcapi2_dropped_event` (`dropped` since the last report, `total` since start), so **every observer
callback must check its `event` argument** and ignore codes it does not handle. A plugin that falls behind therefore loses events
instead of memory. Observers see an event as it happened, before interceptors act on it.

**Interceptors** run synchronously, on the thread that produced the event, and answer:

- `DCAPI2_PASS`: carry on;
- `DCAPI2_CONSUME`: the plugin handled it; drop the message, line or datagram;
- `DCAPI2_REPLACE`: use the text or bytes the plugin set on the context (`set_text` for chat, `set_bytes` for network events).

Up to 16 plugins can intercept the same event; they are called in the order of the Plugins page, each seeing what the one before it
left. Keep an interceptor quick: it is on the path of the message.

Messages that a plugin itself sends through the API (`chat_send`, `pm_send`, `hub_send_raw`, `peer_send`, `udp_send`) skip the
interceptors, so a plugin cannot loop on its own output. Observers still see them.

**Chat events.** `dcapi2_chat_event` has the hub, the user (sender of a received message, recipient of one the user sends), the nick,
the text and flags (`DCAPI2_CHATF_THIRD_PERSON` for "/me", `DCAPI2_CHATF_RICH_TEXT` when the text is RTF0). Text over 256 KiB is not
passed to plugins.

**Decorating.** `CHAT_DECORATE` runs just before a message is shown. The event has the plain text; the context (`dcapi2_intercept_ctx`)
adds `style(start, end, DCAPI2_STYLE_*, arg)` (bold, italic, strike, code, color, background), `link(start, end, url)` (http, https, magnet,
dchub, nmdcs, adc and adcs targets only; at most 2048 bytes, with no space, quote, angle bracket, backslash or control character) and
`replace_range(start, end, text)` (at most 4096 bytes; replaced ranges may not overlap). Offsets are UTF-8 byte offsets into the text and
must fall on character boundaries; a call with a bad range fails with `DCAPI2_E_ARG`. A message gets at most 512 changes. A plugin
cannot put markup of its own into a message: it can only choose from this list. `DCAPI2_CHATF_SYSTEM` is set on a line that is the
program's own text rather than a user's message.

**Network events.** `dcapi2_net_event` has the channel (hub, peer or UDP), the protocol (ADC or NMDC), the hub or peer ID, the remote
address and port, the encoding (`utf-8`, or the charset of an NMDC hub, in which the payload is), and the payload: one protocol line
without its terminator, or one datagram. An **observer** gets the payload cut to the `max_payload` of its `dcapi2_observe_opts` (0 means
the default of 64 KiB; at most 1 MiB); if it was cut, `DCAPI2_NETF_TRUNCATED` is set and `original_len` has the real size. An
**interceptor** gets the whole line (it needs it to be able to replace it), but a line longer than 1 MiB is not offered to interceptors.
`DCAPI2_NETF_BINARY` marks binary data, `DCAPI2_NETF_TLS` an encrypted connection, `DCAPI2_NETF_OUT` a line the program sent.

*Credentials.* A plugin that does not hold `net.tap.credentials` never sees them. In the line the host hands to such an observer, the
NMDC `$MyPass` line becomes `$MyPass *`; in ADC, every parameter of an `HPAS` line becomes `*` and a parameter that begins with `PD`
(private ID) or `KY` (key of encrypted search results) becomes `PD*` or `KY*`; `DCAPI2_NETF_REDACTED` is set. Such a plugin cannot change
what it cannot see: a line that carries credentials is not offered to its interceptors at all.

*Replacing.* `set_bytes` gives the replacement line, up to 1 MiB, **without** its terminator; the host puts the terminator back on a line
it sends. A plugin that consumes or replaces protocol lines can break its own connection; replace with care. After one interceptor
consumes a message, the interceptors behind it are not called.

**Hub and user events** carry the packed records of section 8. **Queue events** carry `dcapi2_queue_info`; the item is named by `target`.

**`UI_READY`** is a state, not a moment: a plugin that subscribes after the interface is up gets it at once. Its `flags` say which
native extension the interface offers. **`CONFIG_CHANGED`** tells the plugin that the user changed one of its settings (`key` names it,
or is empty when several changed); read the setting again.

## 6. Commands

`register_command(name, help, fn, user, &id)` makes `/name args` a command in every hub window and private chat. The name is 1 to 32
characters of `a-z 0-9 _ -`. A name that the program or another plugin already has gives `DCAPI2_E_EXISTS`: a plugin cannot take over a
built-in command. The callback gets the hub (and, in a private chat, the other user), the command as typed and the rest of the line,
trimmed, and runs on the interface thread. Answer with ordinary calls using those IDs (`chat_local` to show a line in that window only).
The commands are listed in `/help`.

## 7. Settings

A plugin's settings have two layers.

**Declared in the manifest** (up to 64): the host draws a settings dialog for the plugin (Plugins page > Settings...) with a field of the
right kind for each, checks what the user types, and stores it. Kinds: `bool`, `int` (with an optional range), `string`, `choice` (a list
of values with labels), `path` and `password`. Each has a key, a label, help text (the tool tip) and an optional default. After the user
changes one, the plugin gets `CONFIG_CHANGED`.

**Read and written by the plugin** with `cfg_get_str`, `cfg_get_i64`, `cfg_get_bool`, `cfg_set_*` and `cfg_remove`. Keys are 1 to 64
characters of `a-z 0-9 _ . -`. A value is a string (up to 64 KiB), a 64-bit integer or a boolean; reading it as another kind gives
`DCAPI2_E_TYPE`, a missing one `DCAPI2_E_NOTFOUND` (so an empty string or a zero is never confused with "not set"). A plugin can keep up to
256 keys and 1 MiB. The values live in a file in the plugin's data folder and are written atomically; a file that cannot be read is moved
aside, not overwritten.

A plugin cannot read the program's own settings. The one place it may write files is its data folder (`host_info.data_dir`).

## 8. Hubs, users and chat

`hub_list`, `hub_find(url)` and `hub_info(id)` give the hubs that are open; `user_find(cid, hub_url)` and `user_info(id)` give users. They need
`hub.read`. The records are packed into the buffer you give:

- `dcapi2_hub_info`: id, protocol (ADC, NMDC), flags (operator, secure, connected), port, users known, address, IP, name and the user's own nick;
- `dcapi2_user_info`: id, hub, protocol, flags (operator, bot, self), ADC session ID, nick, CID (base32), hub address and IP.

`user_find(cid, hub_url)` takes the CID as 39 characters of base32 and an optional hub address (empty: any hub); it returns `DCAPI2_E_NOTFOUND`
for a user who is not online.

`hub_connect(url, nick)` opens a hub window (`adc://`, `adcs://`, `dchub://`, `nmdcs://` or `nmdc://`; no white space; at most 512 bytes) and returns at once with the ID 0: the hub
appears with `HUB_ONLINE`. It opens as when the user opens it (the nick and password of a favorite hub with that address, or else the user's own);
`nick` is reserved and not used in 2.0. It needs an interface to open the window, so the daemon answers `DCAPI2_E_UNSUPPORTED`. `hub_close` turns auto-reconnect off and disconnects. `hub_send_raw` sends one protocol line, without its terminator and
without the terminator character inside (`|` for NMDC, a line feed for ADC), up to 64 KiB, to a hub that is connected (`DCAPI2_E_STATE` otherwise);
`hub_emulate` has a line handled as if the hub had sent it: the line is given as bytes, one line as the hub sends it and as `NET_HUB_IN` reports it (an
NMDC line in the hub's encoding, with the control characters it may hold, such as the flag of a `$MyINFO`), without its terminator and without the
terminator character inside; the call returns at once, the hub's own thread handles the line a moment later, and the line is not offered as a
`NET_HUB_IN` event (a hub that is closed first drops it). Observers see what comes of it (a chat message, say);
interceptors are not called for that. These need `hub.control`. A plugin can open 20 hubs in 10 seconds (`hub_connect`).

`chat_send(hub, text, flags)` says something in a hub (it must be connected; `DCAPI2_CHAT_FLAG_THIRD_PERSON` sends it as "/me"; the other bits
of `flags` are reserved, and a call that sets one gives `DCAPI2_E_ARG`), `pm_send(user, text, flags)` sends a private message, `chat_local(hub, text, kind)` shows a line in that hub's window only (`DCAPI2_LOCAL_CLIENT`,
`_STATUS` or `_SYSTEM`). They need `chat.write`; text is at most 64 KiB and for the first two not empty. Messages sent this way are not offered to
interceptors (your own interceptors included), but observers see them.

**Send rate.** The calls that send (`chat_send`, `pm_send`, `hub_send_raw`, `hub_emulate`, `peer_send`, `udp_send`) share a limit of 100
calls a second for each plugin. Past it a call returns `DCAPI2_E_LIMIT` and has sent nothing; wait a moment and try again. The limit is a
guard against a plugin that loops, not a way to pace traffic: hubs and peers have limits of their own, far lower.

The three kinds of local line (`DCAPI2_LOCAL_CLIENT`, `_STATUS` and `_SYSTEM`) look the same: the program has one style for what it says itself.
The option that filters kick and debug messages hides `_STATUS`, so a line that has to be seen should be `_SYSTEM` or `_CLIENT`.

## 9. Peer connections and UDP

A peer connection (a download, upload or file list transfer with another user) is named by the ID in `dcapi2_net_event.peer`. `peer_info(id)`
(needs `net.tap`) says who it is (the user is 0 until the peer is identified). `peer_send(id, line)` and `peer_close(id, graceless)` need
`net.intercept`. `peer_send` sends one line (up to 64 KiB, no terminator inside; an ADC line must be a well-formed command, or the call fails with
`DCAPI2_E_ARG`, and one the state of the connection does not allow, such as a `CGET` before the peers have exchanged their `CINF`, is not sent and
gives `DCAPI2_E_STATE`). It is refused with `DCAPI2_E_DENIED` on connections of Private Send transfers, which have a channel of their own, and for the
`CPFT` records of Private Send on any connection.
`udp_send(ip, port, data)` needs `net.udp.send`, sends 1 byte to 64 KiB to a port from 1 to 65535, and only to a public IP address given as a
number (a host name, or a private, loopback or link-local address, gives `DCAPI2_E_ARG`), so a plugin cannot be used to probe the local network.

## 10. The download queue

Queue items are named by their target path: an absolute path, or a path relative to the user's download folder (a plugin cannot read where
that is, so `Movies/film.mkv` means the folder and then that path). `queue_info(target)` reads one item (`queue.read`);
`queue_add_file(tth, size, target)`, `queue_add_list(user, flags)`, `queue_remove`, `queue_set_priority` (0 paused, 1 lowest to 5 highest) and
`queue_pause` need `queue.write`. A file needs a root hash that is not zero, and `queue_add_file` only takes a target inside the download
folder: a path that leaves it through `..` or a link gives `DCAPI2_E_ARG`. The `flags` of `queue_add_list` are reserved and must be 0.
`queue_add_file` and `queue_add_list` share a limit of 100 calls in 10 seconds for each plugin (`DCAPI2_E_LIMIT`).

## 11. HTTP

`http_get(request, &id)` downloads from an `https://` address (at most 2048 bytes, port 443) whose host the manifest lists under `HttpHosts` (up to 32).
The request is asynchronous: the result arrives on the dispatcher thread in `done(request, result)`, where `result` has the HTTP `status`, an `error`
(`DCAPI2_OK` or the reason), a `message` that explains an error, the number of bytes `total` and the `body`. Only a 200 answer is a success. The
certificate and the host name are checked (and on Windows the revocation status), a proxy that the user set is used, and a redirect is followed
only if it stays on the same origin and on a listed host. A plugin can have 4 requests running and 16 waiting; the program runs 3 at a time; a
request times out after 60 seconds. The host names in the manifest are what the user agrees to at install time: a name that resolves to an
address on the user's own network is still connected to (the certificate must be valid for the name, so only a server that holds one can
answer), so the user should read the list of hosts in the install dialog.

The body goes to the callback when the request has no `save_path`, up to `max_bytes` (0 means 16 MiB; at most 64 MiB; more gives `DCAPI2_E_LIMIT`
in `error`). With a `save_path`, a plain file name (at most 128 bytes, no folders) that belongs in the plugin's data folder, the body is written to
that file instead, through a `.part` file that replaces the old file only when the download has succeeded; this is the way to fetch something large.
`http_cancel(id)` cancels a request; its callback is still called, with `DCAPI2_E_STATE` in `error`. A plugin that stops cancels its requests and
their callbacks are not called, so what `user` points to is the plugin's to release then (the C++ helper does not release what a callback captured in that case; it is a few bytes for each request that was still running).

## 12. Statistics and host information

`core_stats` (needs `core.stats`) fills `dcapi2_core_stats`: uptime, share bytes and files, totals downloaded and uploaded, current speeds, hubs,
transfers, slots and queue size. `host_info` says which program runs (name, version), the DCAPI2 version it offers, the platform, the interface
language, whether there is an interface, and the plugin's install and data folders. `plugin_running(uuid)` tells whether another plugin runs.
A plugin can declare in its manifest the plugins it needs (`Dependencies`); the host checks them when the plugin starts, not afterward.

## 13. The user interface

The interface features are an extension, found by name: `extension(session, "dcapi2.ui", 1)` returns the table, or NULL when this host does not
have an interface (the daemon) or the plugin holds none of `ui.menu`, `ui.view` and `ui.notify`.

- **Menu items** (`menu_add`, `menu_remove`; `ui.menu`): a label (1 to 64 bytes, on one line), an optional icon (the name of an image file, at most 128
  bytes, in the plugin's install folder) and a callback, in the Plugins menu (`DCAPI2_MENU_PLUGINS`), the context menu of a hub window
  (`DCAPI2_MENU_HUB`) or the context menu of a user (`DCAPI2_MENU_USER`; offered when exactly one user is selected). The callback runs on the interface
  thread and is told the item, and for the hub and user menus the hub and the user. A plugin can have 32 items. When only one plugin has items in a
  menu they are added to it after a separator; when several plugins have, each gets a submenu named after it.
- **Log tabs** (`log_open`, `log_append`, `log_close`; `ui.view`): a read-only tab owned by the plugin, titled 1 to 64 bytes. A line (at most 4096 bytes)
  has a severity (`DCAPI2_SEV_INFO`, `_WARNING`, `_ERROR`) and is shown with the time, and "Warning: " or "Error: " in front when it is not info. The
  tab keeps the most recent text: 5,000 lines. A plugin can have 8 tabs and write 500 lines a second.
  The tab is named "plugin: title" and does not take the focus. The user can close a tab; the
  log goes on (what the plugin writes to it is kept, within the same limits), and "Show log" in the plugin's submenu of the Plugins menu opens the tab
  again. Only `log_close` and the end of the plugin close the log. Tabs can be opened only once the plugin is Running (`DCAPI2_E_STATE` in `start`): open them in the `UI_READY` observer.
- **Notifications and sounds** (`notify`, `play_sound`; `ui.notify`): a balloon whose heading is the plugin's name and the title (a title is at most
  128 bytes and the text 512), and a sound from a file in the plugin's install folder or, failing that, its data folder (a plain file name, at most
  128 bytes; `DCAPI2_E_NOTFOUND` if there is no such file). Both together are limited to 5 in 10 seconds per plugin (`DCAPI2_E_LIMIT`).
- **Native window access** (`ui.native`): `dcapi2.ui.win32` gives the Windows main window (`HWND`) and `post(fn, user)`, which runs `fn` on the interface
  thread later (never after the plugin stopped). It is offered only on Windows. A plugin that draws windows of its own uses it and
  must handle its absence: check the `UI_READY` flags, or the NULL from `extension`. On Linux there is no native extension yet.

The menus are rebuilt when they are opened, so a plugin does not refresh them.

## 14. Security model

- **Consent before code.** Installing reads the package without running any of it. The user sees what the plugin is, the hash of its binary and what it
  asks for, and the focus starts on Cancel.
- **Pinned binary.** The hash of the binary is recorded when it is installed and checked at every start; a binary that changed is not loaded, and the plugin
  has to be installed again.
- **One identity.** The UUID in the manifest is the plugin's identity. A package with another version of the same UUID is an update and asks again, marking
  the abilities that are new.
- **Checked at the call.** Capabilities, argument sizes and text, rates and limits are enforced by the host. A plugin cannot read the program's settings,
  other plugins' files or the user's passwords through the API.
- **No host lock while an observer runs**, and a bounded queue for observers, so a plugin that is slow or stuck costs itself, not the program. A plugin
  that does not stop within 5 seconds keeps its library mapped and cannot be started again until the program restarts.
- **Quarantine** after a crash during loading or the first 15 seconds.
- **What this does not do.** A native library can do anything the user can. Capabilities do not sandbox it. Treat installing a plugin like installing a
  program.

## 15. Limits

| What | Limit |
| --- | --- |
| Subscriptions per plugin | 128 |
| Interceptors per event | 16 |
| Commands per plugin | 64 |
| Menu items per plugin | 32 |
| Log tabs per plugin | 8; 500 lines a second; a line at most 4,096 bytes; a tab keeps 5,000 lines |
| Notifications and sounds | 5 per 10 seconds, together |
| Lines through `log` (the program's system log) | 50 per second, 4,096 bytes each |
| Calls that send: `chat_send`, `pm_send`, `hub_send_raw`, `hub_emulate`, `peer_send`, `udp_send` | 100 per second, together |
| `queue_add_file`, `queue_add_list` | 100 per 10 seconds, together |
| `hub_connect` | 20 per 10 seconds |
| Decorations of one message | 512 |
| Interceptable text | chat 256 KiB; a network line 1 MiB (longer ones are not offered) |
| Settings keys / one value / all values | 256 / 64 KiB / 1 MiB |
| Declared settings / choices of one | 64 / 64 |
| Chat text through the API | 64 KiB (256 KiB of an event) |
| Network payload | 64 KiB by default, at most 1 MiB, per subscription |
| Observer queue | 20,000 events or 8 MiB |
| HTTP requests | 4 running and 16 waiting per plugin; 3 workers for the program; 60 s; 16 MiB (at most 64 MiB) |
| Hosts in `HttpHosts`, dependencies | 32 each |
| Package | at most 1,024 entries, 64 MiB per file, 128 MiB in all; manifest at most 256 KiB |
| Waiting for callbacks when a plugin stops | 5 seconds (and 2 seconds for its dispatcher thread) |

## 16. Versions and compatibility

DCAPI2 is version 2.minor, and this program offers 2.0. A host refuses a plugin that was built for another major version or for a newer minor version than
its own, and shows why. A plugin built against 2.0 runs on every 2.x host. A new minor version appends members to the size-prefixed structs and to the end of
the host table, so test `host->size` (and `DCAPI2_HAS`) before using something that appeared after 2.0. The manifest's `ApiVersion` is the version the plugin
needs; installing is refused (with a message) when the program offers less. An incompatible change would be a new major number with new names (DCAPI3). Optional extensions (`dcapi2.ui`, `dcapi2.ui.win32`) have a version of their
own, in the `version` member of their table, and `min_version` of `extension` is the lowest the plugin can use.

## 17. The C++ helpers

`dcapi2.hpp` is a header-only layer for C++17. It supplies the three exported functions and one object of your class that lives from `start` to `stop`;
subscriptions, commands, menu items and log views as RAII objects that take themselves away when destroyed; callbacks as `std::function` (a lambda may
capture state; exceptions are caught so that none reaches the host); owning copies of the packed records; and `std::string_view` for text. A typed observer,
`host.observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, ...)`, is only called for events of that kind: the report that events were lost never reaches it. An untyped
one, `host.observe(event, [](int32_t event, const void* payload) { ... })`, is called with everything, the report included, and must look at `event`. Everything
the helpers do not wrap is reachable through `Host::table()` and `Host::session()`. See the Hello example (`examples/Hello`) for a plugin that uses commands, an observer,
settings, menu items and a log tab.

## 18. Linux and the daemon

- On Linux a plugin is an ELF shared object (`elf-x64`, `elf-arm64`); the library is loaded with `dlopen`. Build it with `-fvisibility=hidden` so that only
  the three `dcapi2_plugin_*` functions leave it, and link the C++ runtime statically (or keep the plugin to C) so that it does not depend on the program's.
- Menus, log tabs, notifications and settings dialogs are the same for a plugin on Windows and Linux. There is no native window extension
  for Linux yet (`DCAPI2_UIF_QT6` is reserved), so a plugin that needs one must work without it.
- A daemon has no interface: `extension("dcapi2.ui")` returns NULL and `host_info.flags` has `DCAPI2_HOSTF_DAEMON`. Plugins that only use chat, hubs,
  the queue, HTTP and settings run there unchanged; a plugin must carry on when the extension is absent.

## 19. Publishing a plugin

Give people the `.dcext2` file, and they install it from there. Or publish a list of your plugins: people add its address once in the plugin browser of
their program, and from then on see your plugins there, can install them, and see when there is a later version.

A list is one file, `plugins.xml`, on a server with `https://`. The tool makes it from the packages:

```text
python tools/make-plugin-list.py --name "My plugins" --website https://example.org/ \
    --download https://example.org/plugins/ dist/*.dcext2
```

`--download` is where the packages are, without the name of the file. Put `plugins.xml` and the packages on the server, and give people the address of `plugins.xml`.
With the releases of a project on GitHub, `--download https://github.com/NAME/PROJECT/releases/download/TAG/` and both as files of the release do; people can then
give the address of the project (`https://github.com/NAME/PROJECT`), which stands for `releases/latest/download/plugins.xml`.

```xml
<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<PluginList Format="1">
	<Name>My plugins</Name>
	<Date>2027-01-01</Date>
	<Website>https://example.org/</Website>
	<Plugin>
		<UUID>{3f5c1b78-6a2e-4d49-9a1f-8c2b7e5d0a14}</UUID>
		<Name>Hello</Name>
		<Version>1.0.0</Version>
		<ApiVersion>2.0</ApiVersion>
		<Author>You</Author>
		<Description>Says hello.</Description>
		<Website>https://example.org/hello</Website>
		<Capabilities>
			<Capability>chat.write</Capability>
		</Capabilities>
		<Platforms>
			<Platform>elf-x64</Platform>
			<Platform>pe-x64</Platform>
		</Platforms>
		<Package Size="97413" SHA256="(64 hexadecimal digits)">https://example.org/plugins/hello.dcext2</Package>
	</Plugin>
</PluginList>
```

What to know of it:

- **The list is a preview; the package is what counts.** The program downloads the package when the user asks for it, and refuses it when its size or its SHA-256 is not that of the
  list, when it is another plugin or version than the list says, or when it asks for a capability that the list does not have. Then the user sees the same window as for a file,
  and decides there. So make the list again whenever a package changes, and give each change a version of its own.
- **An update** is a later `<Version>` of a plugin that is installed. The browser says so in the list; nothing is updated by itself.
- An entry that is not valid is left out, and the user is told how many were. A list has at most 2 MiB and 2000 plugins, and a package at most 128 MiB.
- Addresses are `https://` only, and so is every address that a server sends the program on to.
- **Nobody has checked your list for the user**, and the program says so when it is added and for as long as it is shown. A program can come with a list of its choice
  that is signed, and take it only with that signature. The list of the plugins of this SDK is signed that way, with a key that only its author has.
