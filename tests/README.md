# Tests

The tests of the [examples](../examples/) and of [Protocol Analyzer](../plugins/ProtocolAnalyzer/): one suite per plugin, a suite for the helpers they share, pretend players for Now Playing, and the stand-in for the host they run against.

```text
cmake -S . -B build -DDCAPI2_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure          # add -C Release with a Visual Studio generator
```

`-DDCAPI2_WERROR=ON` builds the tests with warnings as errors too, as the examples are. The whole run takes about half a minute; a few tests wait on real time on purpose
(the host's rate limits are measured in seconds).

| Test | What it runs |
| --- | --- |
| `hello`, `buddy`, `highlighter`, `filter`, `butler`, `stats`, `releases`, `wiretap`, `nowplaying`, `sentinel`, `workbench` | The real library of that example, loaded and driven through the stand-in: describe, start, events, commands, menus, settings, stop. |
| `nowplaying_units` | The parts of Now Playing without the host: templates, title rules, the wire format of D-Bus (with messages captured from a real `dbus-daemon`, and a fuzz of damaged ones), the VLC, MPD, ListenBrainz and Last.fm parsers, the sockets (against `FakeServer`, which listens on a local port), the poller thread and its timing. On Windows it also runs the `windows` and `winamp` sources against `fake_winplayer.exe`. |
| `nowplaying_mpris`, `nowplaying_mpris_plugin` | Linux, only if `dbus-run-session`, `dbus-send` and `python3` exist. `run_mpris_test.sh` starts a private session bus and two pretend players (`fake_mpris.py`: one named like a player, one like a browser tab), then runs the D-Bus client (`nowplaying_units`) or the whole plugin (`test_nowplaying`) against them. Nothing on your own session bus is touched. |
| `sentinel_units` | The parts of Hub Sentinel without the host (`sentinel_core.hpp`): protocol lines (escaping and the chat lines given back for ADC and NMDC), magnets and safe file names, syslog lines and addresses, the block list, the flood and repeat counters, the quarantine, the shared tables under threads, and random input into each parser. |
| `workbench_units` | The parts of the Workbench without the host (`wb_core.hpp`): the words of a command, numbers, event names, the line written for each event (every record at every size from 0 up, in a buffer of exactly that size, so that a read past the end is caught), the rate gate under threads, and a fuzz. |
| `analyzer_units` | The parts of Protocol Analyzer without Qt and without the host: the decoder (with hostile and random input), what it hides, character sets, the path and the file of the log, the time column, and the engine with its queue and its thread. |
| `analyzer_ui` | Its window without a screen: the list, the filters, the inspector, the preferences, the colors, and what is stored. With `--pictures <folder>` it saves pictures of the window instead of testing it. Only where there is a Qt ([how to build it](../plugins/ProtocolAnalyzer/README.md#build-it)). |
| `analyzer` | The real library of Protocol Analyzer, as the other plugins above, with and without an interface; above all starting and stopping it at any time. Only where there is a Qt. |
| `util`, `util_no_from_chars` | `examples/common/` on its own (text, searching, time, JSON), the second time with the fallback that does not use `std::from_chars` for numbers. |

A suite is `test_<name>.cpp` and takes two arguments: this repository and the folder with the built library (CMake passes both). `ctest -R buddy` runs one; running the program
with a third argument runs a single test of it.

## The stand-in (`mockhost.hpp`, `mockhost.cpp`)

It loads a plugin's library as a host does (`LoadLibrary` or `dlopen`), runs `dcapi2_plugin_describe`, checks the description against the manifest (the capability mask and the UUID
must match), and then plays the host: it implements the table of functions and delivers events. It follows the rules of the API, and the limits of a real host where the API leaves them to it:

- every call is checked against the capabilities the user granted, and the plugin's calls are recorded, so a test can say which capabilities a plugin really used (every example uses every
  capability its manifest lists: `listed and never used [(none)]` in a run's output);
- text must be UTF-8 without control characters; sizes are limited (notification title 128 bytes and text 512, a log line 4096, a configuration string 64 KiB); records are packed into the
  caller's buffer, and a buffer that is too small is reported;
- the call rates are enforced in real time, among them `notify` and `play_sound` (5 per 10 seconds together), `log_append` (500 per second) and the system log (50 per second);
- observers run in order on one dispatcher thread, commands and menu callbacks on a UI thread, and interceptors on the thread that produced the event (a test can say which thread each ran on).
  The observer queue is capped at 20,000 events, and what does not fit is dropped; the stand-in does not model the 8 MiB limit, and it does not tell the plugin about a drop by itself: a
  test sends `DCAPI2_EV_DROPPED` with `emitDropped`, to see what the plugin does with it;
- giving back a subscription waits, as the host does, for that subscription's callback if it is running (up to 5 seconds), except when the callback gives back its own
  subscription; a plugin that holds a lock its callback wants while it gives the subscription back hangs here as it would in the program;
- stopping works as it does: the host takes the subscriptions, commands, menu items, logs and requests away first, so the plugin's own releases answer `DCAPI2_E_STATE`. `CHECK_STOPPED_CLEANLY`
  separates that from a real mistake;
- a library stays in memory when its plugin has stopped, unless it declares `DCAPI2_PLUGIN_UNLOAD_SAFE`;
- HTTP requests are not sent: the test completes them (`completeHttp`) with the status and body it wants.

A test builds a world (hubs, users, a queue, statistics), starts the plugin, makes things happen (`chat`, `emitUserOnline`, `runCommand`, `clickMenu`, `userSetting`, `emitTimerMinute`, ...), waits for the
dispatcher (`sync`), and checks what the plugin did (`sent`, `notices`, `logLinesOf`, `httpCalls`, `queueOps`, the files in its data folder). `testing.hpp` is the whole test frame.

## What this does not tell you

- **It is not a real host.** The stand-in is written from the header, the guide and a reading of the source of a real one. Where the two disagree the real one is right, and only running the plugin in a
  program (in a test profile) can show it.
- It runs on one machine's clock and scheduler. The suites poll for results with generous limits; a very loaded machine can make a timing-dependent check fail without a plugin being wrong.
  `who_is_online` of the Buddy Alert suite failed once in a single Linux run and not again in more than a thousand reruns (alone, in full runs, and with the CPU under load); the cause was not found.
- The size guard of Wire Tap for large network events cannot be reached through the stand-in, and the comma-decimal-locale branch of the `strtod` fallback in `mini_json.hpp` has never run.
- The sanitizer runs behind the claims in [examples/README.md](../examples/README.md#what-has-been-checked-and-what-has-not) (AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer on Linux) were made by
  compiling these same sources with the sanitizer flags; there is no CMake option for it. A sanitizer build needs the examples built the same way, and without the static C++ runtime.
- **Now Playing's other half is other programs.** Its sources were tried against stand-ins (a fake MPRIS player on a private bus, fake VLC and MPD servers, pretend player windows and a pretend Winamp
  on Windows), never a real VLC, MPD, Winamp, ListenBrainz or Last.fm. The window titles of real players are written down from convention. The fake players only say what the plugin expects to hear.
- The tests build with GCC (MinGW-w64 13, GCC 14) and MSVC 19.51 (`/W4 /WX /permissive-`). Clang has not been tried.
