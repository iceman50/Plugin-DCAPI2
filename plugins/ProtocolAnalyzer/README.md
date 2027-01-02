# Protocol Analyzer

Protocol Analyzer shows the ADC, NMDC and UDP traffic of your client in a window, and explains every message: what the command is for, what each field means, and whether
anything about it is not as the protocol says. It is a plugin for programs that have DCAPI2, on Windows and Linux. It only looks: it never blocks or changes a message, and it sends
nothing unless you type `/raw`.

- Version: 1.03 ([CHANGELOG.md](CHANGELOG.md))
- Platforms: Windows and Linux, x64
- Protocols, commands and extensions it knows: [PROTOCOLS.md](PROTOCOLS.md)

## Install it

Add `ProtocolAnalyzer.dcext2` where your program manages its plugins, or open it. The program shows what the plugin asks for:

| Capability | What it is for | Without it |
| --- | --- | --- |
| `net.tap` | See the protocol traffic. | The plugin does not start. |
| `hub.read` | Turn the IDs of hubs, users and connections into names. | Numbers are shown instead. |
| `hub.control` | Send the line you type after `/raw`. | `/raw` cannot send. |
| `ui.menu` | The items in the Plugins menu. | No items there. The window still opens when the program starts, if it was open the last time. |
| `ui.notify` | Say what became of `/raw`. | It is only in the log of the program. |

It does not ask for `net.tap.credentials`, so the program takes the hub password, the private ID and the keys out of every line before the plugin sees it.

On Windows nothing else is needed: Qt is inside the plugin. On Linux the plugin shares Qt 6 with the program that loads it, so the window needs a program that is made with Qt 6
(NoxDC++ is) and Qt 6.8 or later. In a program without windows, or without Qt, the log file and `/raw` still work.

## The window

It opens the first time the plugin runs, and after that whenever it was open the last time. **Protocol Analyzer: show window** and **hide window** in the Plugins menu do what they say.
Closing it only hides it: capture goes on.

**The list** has a row for each message: time, number, direction, protocol, command, category, address, port, peer, a summary, and the line itself. Columns can be moved and resized; right-click
their titles to reset them. Point at a cell that is cut to read all of it.

**The inspector** below explains the message you select: each field by name, what was found wrong, and the line itself. Its *Capture* line tells what the program did to the message before the plugin
saw it: shortened it, removed credentials, or carried it over TLS.

**The filters** above narrow the list down by protocol, address, port, peer, command and category. The search field looks for text in every column. The regular expression knows characters, `.`,
classes such as `[0-9]` and `\d`, `^` and `$`. It has no repetition, groups or alternatives, because those can take very long on a message that somebody made for that. A
filter only hides messages; **Reset filters** brings them back.

**The menu of the list** (right-click) copies the selected messages, one column of them, or the analysis, removes messages from the list, and opens the documentation of the protocol. The usual keys work too:
Ctrl+C, Ctrl+A, Delete, and Ctrl+F for the search field.

**The line at the bottom** counts what is shown, captured, evicted (too old to keep) and dropped (it came faster than it could be analyzed).

A payload that the program marks as binary is never turned into text. It gets a row with its size. A Bloom filter is matched with the `HSND blom` that announced it. The one exception is a search result
of NMDC (`$SR`) in a datagram: the program calls it binary because of the control characters between its parts, but it is text.

## Preferences

They are in the plugin's own window: **Protocol Analyzer: preferences** in the Plugins menu, or the button at the bottom. Changes hold right away.

- **Timestamp format**, written as for `strftime`.
- **Log file.** Every captured message is appended to it, in UTF-8 and with the same redaction as the window. A name without a folder (`protocol.log`) is a file in the plugin's own data folder. At 10 MiB
  the file is renamed and a new one begun; the last three are kept. A problem with the file is shown in the window, and capture goes on.
- **Show sensitive values**, off by default. It turns off the plugin's own redaction for messages captured from then on, in the window *and* in the log file. What the program removed stays removed.
- **Limits** for the messages that wait to be analyzed, the memory they take, and the size of one copy.
- **Appearance**: like the desktop, light or dark, and a color of its own for everything in the list and the inspector. With a high contrast theme of Windows, the colors are those of Windows.

## `/raw`

`/raw <protocol line>` sends one line to the hub in whose window you type it. The program adds the end of the line. Refused are an empty line, one with control characters or line breaks, one of more than
64 KiB, and a `|` in an NMDC line, which would end the command and begin another. What was sent is not written to the log of the program, because it can have a password in it.

This is a tool for experts. Use it only on hubs where you may test.

## Security

Everything that is captured was written by somebody else, and is treated that way.

- **Passwords.** The program removes them first. The plugin hides what still looks like one: the private ID (`PD`) and keys (`KY`) of ADC, password responses, `$MyPass`, and commands of other programs whose name
  speaks of a password or authentication. This happens before the window, the clipboard and the log file get the message.
- **Text that lies about itself.** Control characters, line and paragraph separators, and the characters that turn the direction of text around are written out (`\n`, `\u202E`) or replaced, so no message can look
  like two, or like another one. Nothing from outside is ever shown as HTML.
- **Compressed and encrypted data** is not unpacked.
- **The log file** has to be an ordinary file. Refused are links, folders and devices, `..` in the path, and on Windows also network paths (`\\server\...`), `\\?\` paths, data streams and reserved
  names (`CON`, `NUL`); on Linux `/dev`, `/proc` and `/sys`. The path is checked when you set it, and the file each time it is written to. On Linux a new log file can only be read by you.
- **No network code.** The plugin has none of its own. Only the menu item for the documentation opens a page, in your browser.

Everything has a limit:

| What | Limit |
| --- | --- |
| One message | 64 KiB |
| Decoded fields of a message, and their length | 64, 4 KiB each |
| Text of the inspector | 32 KiB |
| Messages waiting to be analyzed | 1,024 and 4 MiB (64 to 65,536 and 1 to 64 MiB in the preferences) |
| Messages kept | 20,000 and 64 MiB |
| One copy | 4 MiB (1 to 64 MiB in the preferences) |
| Regular expression | 256 characters |
| Path of the log file | 240 bytes on Windows, 1,024 on Linux |
| `protocol-definitions.xml` | 1 MiB |

When as many messages wait as may, the plugin takes the next one only when there is room again, and the program keeps the others for it meanwhile. So all users of a large hub are there after a login. If there
is no room for a second, messages are dropped and counted until there is. Of the messages that are kept, the oldest go first.

## Build it

You need what the [other plugins](../../README.md#quick-start) need, CMake 3.21 or newer, and Qt 6.8 or later:

- **Linux:** the development files of Qt 6 from your distribution (`qt6-base-dev` on Debian, `qt6-base` on Arch Linux, `qt6-qtbase-devel` on Fedora).
- **Windows:** a *static* Qt, built with the compiler that you use. It becomes a part of the plugin.

```text
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=<folder of Qt>
cmake --build build --target ProtocolAnalyzer_dcext2
```

Run from the top of the repository, this makes `build/plugins/ProtocolAnalyzer/ProtocolAnalyzer.dcext2`. `CMAKE_PREFIX_PATH` is not needed for the Qt of a Linux distribution. Without a Qt that fits, the
repository builds without this plugin and says so. This folder can also be built on its own, with the target `dcext2`.

It has been built with MinGW-w64 GCC 15.2 and a static Qt 6.12.1, and on Debian 13 (Qt 6.8, GCC 14), Fedora 44 and Arch Linux (GCC 16). MSVC has not been tried.

The tests are `analyzer_units`, `analyzer_ui` and `analyzer` in [tests/](../../tests/README.md).

## How it is made

| Files in `src/` | What they do |
| --- | --- |
| `Plugin.cpp` | The plugin as the program sees it: observers, menu items, `/raw`, start and stop. |
| `CaptureBuilder`, `TextConv`, `Capture.h` | Make UTF-8 text with limits out of an event of the program, whatever character set the hub uses. |
| `CaptureEngine` | The queue, and the thread that analyzes messages and writes the log. |
| `ProtocolAnalyzer`, `ProtocolDefinitions` | The decoder, and the definitions in `protocol-definitions.xml`. |
| `LogFile`, `LogPath`, `TimestampFormat` | The log file, the rule for its path, and the time column. |
| `Settings`, `Palette`, `HostBridge` | The settings, which the program stores. |
| `QtRuntime` | The thread for the window: the interface thread of the program where the two share a Qt, and a thread of its own with a Qt of its own on Windows. |
| `AnalyzerWindow`, `MessageModel`, `MessageList`, `Inspector`, `PreferencesDialog`, `Theme` | The window. |

Nothing of the window runs while the program waits, and nothing in it opens a nested event loop. So the plugin can be stopped at any moment, whatever dialog is open.

## License

Copyright (C) 2012 Jacek Sieka (the DevPlugin example of DC++, where the window comes from) and 2022-2026 iceman50.

Protocol Analyzer as a whole is licensed under the GNU General Public License, version 3 or (at your option) any later version: [LICENSE.txt](LICENSE.txt). Some of its files may also be used under version
2 or later; each file says which. The library for Windows contains Qt and the runtime of the compiler: [THIRD-PARTY.txt](THIRD-PARTY.txt) has their licenses.
