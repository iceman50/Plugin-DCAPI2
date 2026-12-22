# Plugin-DCAPI2

The plugin API of NoxDC++ (**DCAPI2**), with an example plugin to start from.

NoxDC++ is a client for the Direct Connect and Advanced Direct Connect networks, based on DC++. This repository is the SDK for its plugins and a place to build them in:
the API header, optional C++ helpers, a complete example plugin, the tool that packs a plugin into a `.dcext2` file, the schema of the manifest, and the documentation.[^ai]

A plugin is a shared library (a DLL on Windows, a `.so` on Linux) plus a small manifest, packed into one `.dcext2` file. NoxDC++ shows the user what a plugin is and
what it asks for before it installs anything. The API is plain C with an optional C++17 layer, so a plugin can be written in C or C++ and built with MSVC, MinGW-w64,
GCC or Clang.

DCAPI2 replaces the plugin interface of DC++ (ABI 8, `.dcext`) outright; there is no compatibility layer. [docs/dcapi2-migration.md](docs/dcapi2-migration.md) says
where each part of the old interface went.

> **A plugin runs with the rights of the user.** The capabilities it lists are what the user consents to when installing it; they are not a sandbox. Install only
> plugins you trust.

## What is here

| Path | What it is |
| --- | --- |
| `include/dcapi2.h` | The API: C99 and C++, no dependencies beyond `<stddef.h>` and `<stdint.h>`. The reference of every call is in its comments. |
| `include/dcapi2.hpp` | Optional C++17 helpers: the three exports from a class, RAII subscriptions, commands, menu items and log tabs, `std::function` callbacks, `std::string_view`. |
| `examples/hello/` | A complete plugin: a command, an observer, settings, menu items, a log tab and a notification. `hello.cpp`, `info.xml` (the manifest) and a `CMakeLists.txt` that also packs it. |
| `tools/dcext2-pack.py` | Builds a `.dcext2` from a manifest and the libraries, checking what the program checks at install. `--check` validates a manifest without packing anything. |
| `tools/sync-from-nox.py` | Refreshes the files that come from the NoxDC++ source tree ([Keeping it up to date](#keeping-it-up-to-date)). |
| `schemas/dcext2.xsd` | The schema of the manifest (`info.xml`). |
| `docs/dcapi2-guide.md` | How DCAPI2 works: lifecycle, rules, capabilities, events, limits. Read it after this page. |
| `docs/dcapi2-migration.md` | For plugins written for the old API (ABI 8): where everything went. |
| `docs/Plugin format (dcext2).txt` | The package format, in detail. |

## Quick start

You need a C++17 compiler, CMake 3.16 or newer, and Python 3. Plugins are 64-bit (x64 or arm64).

On Windows with Visual Studio:

```text
cmake -S . -B build
cmake --build build --config Release --target dcext2
```

On Windows with MinGW-w64:

```text
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dcext2
```

On Linux:

```text
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dcext2
```

`build/examples/hello/hello.dcext2` is the package. (A Visual Studio generator builds the Debug configuration unless you add `--config Release`; the other generators
take the configuration from `CMAKE_BUILD_TYPE` and ignore `--config`.)

Install it in NoxDC++ with **File > Plugins > Add**, or open the file (on Windows, with the program registered for `.dcext2` on the Advanced settings page,
double-click it). The program shows what the plugin is and what it asks for, with the SHA-256 of its library, and installs it when you say so. Then type `/hello` in a
hub window, or look in **File > Plugins > Hello**.

**Test with a profile of its own** so that a plugin under development cannot touch your everyday settings. On Linux start `nox-qt --config /path/to/test-profile/`.
On Windows unpack the portable version to a folder of its own: everything it stores stays there.

## Compilers and runtimes

Only a C interface crosses between the program and a plugin: no C++ types, no exceptions, no memory that one side allocates and the other frees. So a plugin does not
have to be built with the compiler that built the program, and it carries its own C++ runtime. What it has to be is a 64-bit shared library for its platform (x64 or
arm64) that uses the platform's normal C calling convention, which every compiler does by default.

| Compiler | Tried |
| --- | --- |
| MSVC 19.51 (Visual Studio 2026), `/MT` and `/MD` | Yes. The example builds without a warning at `/W4 /WX /permissive-`, the C example below at `/TC /std:c11 /W4 /WX`, and the program loads and runs the example. |
| MinGW-w64 GCC 13 | Yes. This is the compiler the program itself is built with. |
| GCC 14 on Linux | Yes. |
| Clang (clang-cl, LLVM MinGW, Linux) | No. It follows the same ABI, so it should work; build the example with it first. |

Only x64 has been run so far. The format accepts arm64 libraries, but none has been tried.

- **MSVC.** The example's `CMakeLists.txt` builds with the static runtime (`/MT`), so the library needs nothing installed next to it; with `/MD` the user needs the Visual C++
  Redistributable. Compile with `/utf-8`: the API takes UTF-8, and without the switch MSVC encodes string literals in the system's ANSI code page (the example's
  `CMakeLists.txt` sets it).
- **MinGW-w64.** Link the runtime statically (`-static`), as the example does.
- **GCC and Clang on Linux.** Build with `-fvisibility=hidden` so that only the three functions leave the library.
- A callback must never let a C++ exception out. The callbacks you give to `dcapi2.hpp` are wrapped so that one is caught; in an `extern "C"` function of your own, catch it yourself.

## Your own plugin

1. **Copy `examples/hello`** to a folder of your own and build that folder on its own, as the example is built (`cmake -S <folder> -B <build folder>`). Inside this repository a
   folder two levels down (`plugins/<name>/`) finds `include/` and `tools/` by itself; anywhere else, for example in a repository of its own, give CMake
   `-DDCAPI2_SDK=<path of this folder>`. The example's targets are called `hello` and `dcext2`, so do not add two copies of it to one CMake build.
2. **Give the plugin a new UUID** (the identity of the plugin: two plugins must never share one), a name and a version, in `hello.cpp` (the `DCAPI2_PLUGIN` line at the
   end) and in `info.xml`. The two must agree: the program refuses a library whose UUID or version differs from the manifest's.
3. **List what it needs.** Every capability the plugin uses goes in the `<Capabilities>` of `info.xml` and in the capability mask of `DCAPI2_PLUGIN` (the mask may
   not ask for more than the manifest does). The calls say which one they need in `dcapi2.h`; the guide has a table. Ask for as little as you can: the user sees the
   list, and can refuse any item.
4. **Write `start`.** Subscribe to events, register commands and menu items, read settings. Return `DCAPI2_OK`. Do not block, and do not open log tabs yet (do that
   when `DCAPI2_EV_UI_READY` arrives).
5. **Declare settings** in `info.xml` (bool, int with a range, string, choice, path, password): the program draws the dialog and calls you back with
   `DCAPI2_EV_CONFIG_CHANGED`. Read them with `get_bool`, `get_int`, `get_string`.
6. **Build and pack**, for each platform you support: `dcext2-pack.py` takes one `--binary <platform>=<file>` per platform
   (`pe-x64`, `pe-arm64`, `elf-x64`, `elf-arm64`) and `--file <path>` for each extra file.

```text
python tools/dcext2-pack.py --manifest info.xml \
    --binary pe-x64=build-win/hello.dll --binary elf-x64=build-linux/hello.so \
    --file icons/hello.png -o hello.dcext2
python tools/dcext2-pack.py --manifest info.xml --check       # only checks the manifest
```

The tool writes `info.xml` first, adds a `<Plugin>` element for every library and a `<Files>` element for every extra file, and refuses what the program would refuse
(a bad UUID or version, an unknown capability, a setting key with the wrong characters, a path that is not allowed in a package, a file over the limits).

### Without the C++ helpers

A plugin in C, or in C++ without `dcapi2.hpp`, exports the three functions itself:

```c
#include <dcapi2.h>

static const dcapi2_host* host;
static dcapi2_session* session;

static void on_chat(dcapi2_session* s, void* user, int32_t event, const void* payload) {
    (void)s; (void)user;
    if (event != DCAPI2_EV_CHAT_IN) return;              /* a report of lost events comes to this callback too */
    const dcapi2_chat_event* chat = (const dcapi2_chat_event*)payload;
    (void)chat;   /* chat->nick.data / .len, chat->text.data / .len: valid until this function returns */
}

DCAPI2_EXPORT dcapi2_status dcapi2_plugin_describe(dcapi2_plugin_desc* out) {
    if (!out || out->size < sizeof *out) return DCAPI2_E_ARG;
    out->flags = 0;
    out->api_major = DCAPI2_MAJOR;
    out->api_minor = DCAPI2_MINOR;
    out->capabilities = DCAPI2_CAP_CHAT_READ;
    out->uuid = "{c2a4d1c6-4f4b-4a0a-9a3c-5c27d2c3e1a1}";
    out->name = "Example";
    out->version = "1.0.0";
    return DCAPI2_OK;
}

DCAPI2_EXPORT dcapi2_status dcapi2_plugin_start(dcapi2_session* s, const dcapi2_host* h) {
    dcapi2_id subscription = 0;
    session = s;
    host = h;
    return host->observe(session, DCAPI2_EV_CHAT_IN, NULL, on_chat, NULL, &subscription);
}

DCAPI2_EXPORT void dcapi2_plugin_stop(dcapi2_session* s) { (void)s; }   /* the host takes the subscription away */
```

Build it as a shared library, with `-fvisibility=hidden` (GCC, Clang) so that only the three functions leave it.

## Rules worth knowing before the first run

- A struct that crosses the boundary begins with `uint32_t size`. Set it to the size of the struct you were built with; test `DCAPI2_HAS(ptr, type, member)` before
  you use a member that a host older than your header might not have. `host->size` is the same for the table.
- Observers run on **one thread the host owns for your plugin**, one callback at a time. Interceptors run on the thread that produced the event: keep them quick, and
  do not wait for anything in them. Commands and menu callbacks run on the interface thread.
- Every observer callback is called with an event number. When events were lost because the plugin fell behind, the callback of the observer that lost one is called
  once with `DCAPI2_EV_DROPPED`. A callback that handles one kind of event must check the number first. (The typed `observe<E>` of `dcapi2.hpp` does.)
- Nothing a callback is given outlives the callback. Copy what you keep.
- A call without the capability fails with `DCAPI2_E_DENIED`: a plugin must work, or say why not, when the user refuses something it asked for.
- `dcapi2::status_name(status)` (in `dcapi2.hpp`) turns a status into words for a log line.
- Where there is no interface (the daemon `noxdcppd`) the interface calls answer `DCAPI2_E_UNSUPPORTED`. Do not treat that as a failure to start.

## Where to look when it does not work

- **The Plugins page** (Settings > Plugins) shows the state of each plugin and, for a failed one, why: the library could not be loaded, the library and the manifest
  disagree, the library changed since it was installed, a plugin it needs is not running, `start` returned a failure, or the program ended while the plugin was loading
  (Quarantined: enable it again to retry).
- **The system log** has what the program says about the plugin, and what the plugin says with `log` (prefixed with its name).
- **A log tab** of your own (`ui.view`) is the easiest place for a plugin to say more.
- A plugin that was updated while the old library was still mapped starts after a restart of NoxDC++.
- Run the plugin once under a debugger or a sanitizer if you can: the program never calls into it with a lock held, so a hang or a crash is in the plugin or at the
  boundary.

## Versions

DCAPI2 is 2.0. A plugin built for 2.0 runs on every 2.x program. The program refuses a plugin built for a different major version, or for a newer minor version than it
offers. Optional extensions (`dcapi2.ui`, `dcapi2.ui.win32`) have versions of their own.

## Keeping it up to date

The program defines the API: `include/dcapi2.h` is `dcpp/plugins/dcapi2.h` in the NoxDC++ source tree, and the C++ helpers, the example, the pack tool, the schema and the
three documents are kept there too (`sdk/dcapi2`, `schemas`, `docs`). Those files are copies. Change them in the NoxDC++ tree, so that the program is built and tested with
what you ship, and refresh this folder:

```text
python tools/sync-from-nox.py --check      # what differs; changes nothing
python tools/sync-from-nox.py              # copy what differs
```

The tool looks for the NoxDC++ source in `../NoxDCPlusPlus-Source`; `--nox <folder>` names another. A file that has changes here that git has not committed is kept as it is
(commit or discard the change, or use `--force`), so an edit made in this folder is never lost silently. `README.md`, `LICENSE`, `CMakeLists.txt` and the other files that
exist only here are never touched.

## License

Copyright (C) 2026 iceman50. DCAPI2 is free software, licensed under the GNU General Public License, version 3 or (at your option) any later version; see [LICENSE](LICENSE).

[^ai]: Parts of this project's code, documentation and example were written, reviewed and tested with the help of Claude, an AI model by Anthropic.
