# Examples

Eleven plugins that use DCAPI2. [`Hello`](Hello/) is the small one to start from. Eight each do one useful job and, between them, show every part of the API a plugin
author is likely to reach for: observers, interceptors, commands, menus, log tabs, notifications and sounds, settings, timers, the queue, the network tap, HTTP, and a thread
of the plugin's own for work that waits on another program. The last two use all of it: [`HubSentinel`](HubSentinel/) for a reason in every part (a toolkit for hub
operators), and [`Workbench`](Workbench/) as a tool for people who write plugins (every call of the host table at the end of a command, and a self-test of the host).

Every plugin has a header comment that says what it shows of the API and why it is written the way it is. Read the one for the part you need.

| Example | What it does | What it shows | Asks for |
| --- | --- | --- | --- |
| [`Hello`](Hello/) | Says hello. | The smallest complete plugin: a command, an observer, settings, menu items, a log tab and a notification. | `chat.read`, `chat.write`, `hub.read` and the UI capabilities |
| [`BuddyAlert`](BuddyAlert/) | Tells you when someone on your buddy list comes online, in any hub. A menu item in the context menu of a user adds or removes a buddy. | A busy observer (every user of a hub arrives at once), a user context menu, values the plugin keeps itself, a timer used to batch alerts, a notification and a sound shipped in the package. | `hub.read`, `ui.menu`, `ui.view`, `ui.notify` |
| [`ChatHighlighter`](ChatHighlighter/) | Makes your names and keywords stand out in chat; turns a pasted TTH into a magnet link, `#123` into an issue link, and (if you like) `:fire:` into an emoji. | The decorate interceptor: it changes only what is shown, never what is sent or stored. It runs on someone else's thread, so it reads its settings in a pointer copy and calls nothing. | `chat.intercept`, `hub.read` |
| [`ChatFilter`](ChatFilter/) | Hides messages that contain words you list, covers words with asterisks, hides repeats and floods, and records everything it hid in a tab. `/chatfilter pause\|resume\|status\|clear`. | Interceptors that drop or rewrite a message (`PASS`, `CONSUME`, `REPLACE`), linear-time matching of text that strangers wrote, bounds on everything it remembers. | `chat.intercept`, `hub.read`, `ui.view`, `ui.notify` |
| [`DownloadButler`](DownloadButler/) | Gives each download a priority by file type or size, tells you once when downloads finish, and tells you about one that has stopped moving. `/butler status\|rules`. | The queue events and `queue_set_priority`, respecting a priority the user chose, summarizing ten thousand events in a few lines. | `queue.read`, `queue.write`, `ui.view`, `ui.notify` |
| [`StatsLogger`](StatsLogger/) | Appends a line of the client's numbers to a CSV file once a minute (one file a month, old months deleted). `/statslog` shows the numbers to you; `/statslog share` sends them to the chat, only when you ask. | `core_stats`, timers that carry the time, the plugin's own data folder, `chat_local` against `chat_send`. Works without a window, in a daemon. | `core.stats`, `chat.write` |
| [`ReleaseWatcher`](ReleaseWatcher/) | Looks at the releases of up to five GitHub repositories and tells you when there is a new one. `/releases check\|status`. | `http_get` (HTTPS, GET only, hosts listed in the manifest), reading JSON that came from outside with limits, remembering what was seen across restarts, a polite use of someone else's rate limit. | `http`, `ui.view`, `ui.notify` |
| [`WireTap`](WireTap/) | Shows the protocol lines your client sends and receives, in a tab. Off until you start it; stops by itself. `/wiretap on\|off\|status`. | The network tap: one observer for each kind of line, the host cutting lines before they are queued, redaction by the host, rate limits, and how to be careful with something this revealing. | `net.tap`, `ui.view`, `ui.menu` |
| [`NowPlaying`](NowPlaying/) | Tells the chat what you are listening to, on Windows and Linux: `/np` (to the chat you typed it in), `/np me` (to you first), `/np auto` (every new track in a hub, off until you turn it on), `/np private`, `/np history\|stats\|players\|status\|source`. Reads Winamp and the windows of foobar2000, VLC, MPC, mpv, PotPlayer and Spotify (Windows), MPRIS players (Linux), VLC's web interface, MPD, a text file, and the "listening now" of ListenBrainz and Last.fm. The line is a template you write, with a progress bar. | A thread of the plugin's own for everything that waits (the host's threads are never held), a hand-written D-Bus client, `http_get` for two services, `DCAPI2_EV_TIMER_SECOND` as the plugin's clock, commands and three kinds of menu, values the plugin keeps itself, and what to do with text from a stranger's file tags before it goes to a chat. | `chat.write`, `hub.read`, `ui.menu`, `ui.view`, `ui.notify`, `http` |
| [`HubSentinel`](HubSentinel/) | A toolkit for keeping a hub pleasant. It drops floods, repeats and blocked words (and shows them after all on request), marks people you watch and tells you when they come online (`/sentinel seen`), guards what you send, limits searches, closes peer connections from blocked users, prepares kicks (dry run first, then `/sentinel confirm`), opens and closes groups of hubs, fetches file lists, reads a block list from the web, and logs what it did, also to syslog. | Every part of the API, each for a reason: interceptors of chat, decorate and the protocol on the producer's thread (an immutable snapshot, never a host call), `hub_emulate`, `hub_send_raw`, peer and UDP sends, the queue, `http_get`, `core_stats`, `plugin_running`, three kinds of menu, and `ui.native` with `post()` to flash the taskbar on Windows. | Every capability except `net.tap.credentials` |
| [`Workbench`](Workbench/) | A tool for people who write plugins. `/api <verb>` makes one call of the host table and says what the host answered, by name: hubs, users, settings, chat, the queue, peers, UDP, HTTP, menus, tabs, notifications, sounds and the native window. `/api watch` and `/api intercept` show events, or change them, for a few minutes. `/api selftest` runs about 80 checks that the host answers as the header says. | The whole host table from one place, the threads each callback runs on, packed records read by size and `DCAPI2_HAS`, interceptors that pass, consume, replace or mark, and handles given back with no lock held. | Every capability except `net.tap.credentials` |

Some choices worth knowing about:

- **`/statslog`, not `/stats`.** The program has a `/stats` command of its own.
- **Wire Tap never asks for `net.tap.credentials`.** The host removes the hub password (`HPAS`, `$MyPass`) and the private ID and key parameters from each line before the
  plugin sees it. Chat and private messages are on the wire too, so by default the plugin shows only that there was one and how long it was. Searches and addresses are
  shown, because that is what the tool is for. Nothing is written to a file, and a setting cannot turn capture on: only the menu item or `/wiretap on` does.
- **Release Watcher** reads public data and sends nothing of yours: no token, no cookie. The first time it sees a repository it only remembers the latest release.
- **Stats Logger and Download Butler** write only to their own data folder and the queue, and only what the setting says. The butler never removes a download.
- **Now Playing shares nothing by itself.** `/np` is a command you type; the announcement of each new track is off in every hub until you turn it on in that hub (`/np auto on` or
  the hub's menu), waits until a track has stayed on for a few seconds, and keeps a minimum gap and a cap per hour. Browsers are left out by default, because what a tab plays is not
  what you chose to listen to. Whatever a track says (tags are written by strangers) is cleaned, made one line, cut short, and given an `NP: ` in front when it would otherwise look
  like a command of the hub. The passwords of VLC and MPD go to `127.0.0.1` only. It does not ask to read chat, or for `net.tap.credentials`.
- **Hub Sentinel and the Workbench ask for every capability but one**: neither asks for `net.tap.credentials`. That many capabilities is a lot to grant, so the manifest of each says
  what each is for, and both start working with whatever subset the user grants.
- **Hub Sentinel's kicks start in a dry run**, and a kick is sent only after `/sentinel confirm`. Its interceptors leave operators and hub bots alone, and what it drops can be shown
  after all (`/sentinel release`).
- **The Workbench sends only when you tell it to.** Its watches and interceptors end by themselves after a few minutes, and a Plugins menu item ends them all at once, so an
  interceptor that drops what you type cannot lock you out. It fetches only from the hosts in its manifest (`example.com`). Each send of the self-test has an argument the header says is refused (hub 0, a reserved flag,
  a loopback address), so a host that works sends nothing. The self-test's one setting is removed again, and its temporary tab is closed.
- **Now Playing talks to other programs from its own thread**, because a player that does not answer must not hold one of the host's threads. That thread, the sockets to VLC and
  MPD, and the session bus of Linux are the plugin's own business; the capabilities are consent for what the host does, not a fence round the process. The manifest's description says what it reads and where it connects.

## Build, pack, install

You need a C++17 compiler, CMake 3.16 or newer, and Python 3 (see the [README](../README.md#quick-start) for each platform). From the top of this repository:

```text
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dcext2_all
```

`dcext2_all` builds all eleven; `--target <name>_dcext2` builds one (for example `WireTap_dcext2`). The packages are `build/examples/<folder>/<name>.dcext2`. Install one in
a program that has DCAPI2, which shows what it asks for first. Use a test profile, as the [README](../README.md#quick-start) says.

Add `-DDCAPI2_WERROR=ON` to build with warnings as errors, as the examples were built.

## How they are built

A plugin has one name for its folder, its main source file, its CMake target, its library and its package, in PascalCase (`HubSentinel`, `HubSentinel.dll`,
`HubSentinel.dcext2`); the `<Name>` in its manifest is the one that users see, in words (Hub Sentinel). Versions have two parts (`1.00`).

Each folder has a `CMakeLists.txt` of a few lines that calls `dcapi2_add_plugin` from [`cmake/dcapi2_plugin.cmake`](../cmake/dcapi2_plugin.cmake): one shared library, the
static C++ runtime (on Windows; on Linux the system's `libstdc++`, unless [`tools/build-dist.py --static-runtime`](../tools/build-dist.py) links it in), hidden symbols (and on Linux a linker version script, so that only the
three entry points leave the library), and a target that packs the `.dcext2`. [`common/`](common/) has what several of them share:

| File | What it has |
| --- | --- |
| `plugin_util.hpp` | Text that came from strangers: UTF-8 checks, `clean()` (what is safe to show), case-insensitive search without regular expressions, needle lists, `split`, `format_utc`. |
| `plugin_support.hpp` | `Snapshot<T>` (an immutable settings object that callbacks read without a lock), `notify()` with the host's shared allowance (`NotifyBudget`), `OwnNicks`, `LogTab`. |
| `mini_json.hpp` | A strict JSON reader for what `http_get` brings back: depth and size limits, no reading past the end. |
| `make_sounds.py` | Writes the two short sounds (`buddy.wav`, `done.wav`) from nothing, so that they have no source other than the script. |

## Versions

- **1.01** (2027-01-02): the author named in all eleven packages is now iceman50 instead of NoxDC++. That is the reason for the new version, and the only change: the plugins do what they did
  before, and keep their settings.
- **1.00** (2027-01-01): the first release.

## Rules all of them follow

These are the rules of the guide, applied; they are the part to copy.

- **Ask for as little as possible**, and keep the capability mask of the library equal to the manifest's.
- **What a stranger wrote is data.** Names, messages, tags and release notes are cleaned before they are shown, searched in linear time (no regular expressions), and read
  only as far as a limit. A link is built from a validated template and validated pieces.
- **Everything is bounded**: patterns, tables, queues, lines per second, bytes read, and the time a request may take. Where a limit is reached the plugin says so once.
- **Respect the host's limits** (five notifications and sounds in ten seconds, 50 log lines a second): the plugins batch, and make one notification for a group of events.
- **Callbacks never throw into the host, and an interceptor never calls it.** State that callbacks share is behind a short lock, an atomic, or an immutable snapshot that is
  replaced whole. A lock is not held while the host is called, with one deliberate exception: Wire Tap's lock around starting and stopping capture, which no callback that
  sees traffic ever takes (its header says why that is safe).
- **Work without a window.** Where there is no interface (a daemon) the plugins write to the system log, or, when a window is the whole point (Wire Tap), say so and do
  nothing.
- **Say what is wrong, once.** A refusal (`DCAPI2_E_DENIED`), a limit, or a bad setting is reported in words, and a plugin that cannot do what it was installed for still
  starts.

## How the code is written

- The standard library is brought in by name, at the top of each file, with `using std::string, std::vector;` and the like (in a header, inside the namespace of the project, never in the
  global one; `using namespace std` is not used). `std::move` and `std::forward` stay qualified, as does a name that the file already uses for something else.
- Data members have plain names (`api`, `mtx`, `logTab`), not a trailing underscore. Where a member and a local would share a name, the member has the more specific one.
- Comments say why, in the top comment of a file what it shows of the API, and a line that is worth a comment gets it at its end, in line with its neighbors.

## What has been checked, and what has not

Built against this repository's `include/dcapi2.h` with MinGW-w64 GCC 13 and MSVC 19.51 (`/W4 /WX /permissive-`, `/MT`) on Windows and GCC 14 on Linux, with warnings as errors. Each plugin was run through a test of its own
against a **stand-in for the host** (a program that implements the host table and delivers events), including several threads and hostile input, and under
AddressSanitizer, UndefinedBehaviorSanitizer and ThreadSanitizer on Linux. The tests are in [`tests/`](../tests/) (`-DDCAPI2_BUILD_TESTS=ON`, then `ctest`); [`tests/README.md`](../tests/README.md) says what the
stand-in does and does not do. The sanitizer runs were made with a build of the same sources and are not part of the CMake setup. Each packaged manifest was checked against `schemas/dcext2.xsd` and by `tools/dcext2-pack.py`; every
capability a manifest lists is one the plugin's calls were checked against, and the library's capability mask equals the manifest's.

- **In a real host they have been started, and little more.** All eleven packages of version 1.01 start and stop in one on Windows and on Linux (Debian) with everything they ask for, and
  `/api selftest` of the Workbench said 109 passed, 0 failed, 2 skipped on Windows with version 1.00. Apart from adding a buddy and the alert for one, what each plugin does has been tried with the
  stand-in only. Install them in a test profile first.
- **Now Playing has been checked less against the real thing than the others, because its other half is other programs.** The sources were run against stand-ins: a fake MPRIS
  player on a private D-Bus daemon (the D-Bus client was also fuzzed with six million damaged messages under sanitizers), fake VLC and MPD servers on a local port, a pretend
  Winamp and pretend player windows (`tests/fake_winplayer.cpp`, Windows), and files. The title formats of foobar2000, VLC, MPC-HC, mpv, PotPlayer and Spotify (the `windows`
  source) come from how those programs are known to name their windows, not from running them; where yours differs, the `title_rules` setting takes a rule of your own.
  VLC's web interface and MPD have not been talked to by a real VLC or MPD, ListenBrainz and Last.fm not at all (a test answers for them), and real Winamp was not available.
  On Linux the plugin needs the user's session bus (`DBUS_SESSION_BUS_ADDRESS`, else `/run/user/<uid>/bus`); without one it finds no MPRIS players and `/np status` says there is no bus.
- Clang and arm64 have not been tried. The tests ran against the MSVC-built libraries on Windows (x64) and against the GCC-built ones on Linux (x64).
- One test (`who_is_online` of Buddy Alert) failed once in a single run on Linux and has not failed since, in over a thousand reruns; the cause was not found.
