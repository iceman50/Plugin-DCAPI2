# Changelog

All notable changes to Protocol Analyzer are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project uses a two-component public version, beginning with 1.00 after the
Protocol Analyzer rebrand. Earlier DevPlugin releases are retained below as
legacy history.

## [1.03] - Unreleased

### Added

- Linux. The same plugin runs on Windows and Linux (x64), and one package has the
  library for both.
- A preferences dialog with everything in one place: capture, log file, limits,
  appearance, and the colors. **Protocol Analyzer: preferences** in the Plugins
  menu opens it.
- The appearance can follow the desktop, and the colors of a high contrast theme
  of Windows are used when there is one.
- Full ADC `BBS0` bulletin-board analysis: feature negotiation, board descriptors
  and permission masks, subscriptions and direct entry requests, index entries and
  tombstones, post submission and withdrawal, canonical `IBB0` post documents, and
  BBS0 refusal status codes.
- A bounded `protocol-definitions.xml` catalog, read at startup, for all ADC and
  NMDC commands and features, generic ADC fields, descriptions, commands that only
  the catalog knows, translations, and ADC routing constraints. Without a valid
  catalog, the definitions inside the plugin are used.
- ADC `HIS0` chat-history analysis: the `HT` history start time on a client's first
  `BINF`, the hub's `TS` time stamp on main-chat lines, replayed `IMSG` lines marked
  `HI1` with the original sender's `NI` and `ID`, and the `IHIS` end-of-replay
  command with its `CT` count and `GP` flag. Times are shown as UTC dates, and
  misplaced or forged history markers are flagged.
- The commands and extension tokens of NMDC specification 1.6: `$PortTest`, the
  FDCX wallet commands (`$FDCX`, `$FDCXH`, `$FDCXT`, `$FDCXR`, with bech32 address
  and keyprint checks), direct private chat (`$CCPM`, `$MSG`, `$FILE`, `$FILEGET`,
  `$FILEDATA`, `$FILENO`, and `$Close transfer`), `$Avatar`, and the `NATIP6`,
  `PortTest`, `FDCX`, `CCPM`, and `Avatar` `$Supports` tokens.
- Tests in the repository: the parts without a window, the window, and the whole
  plugin in a stand-in for the program.

### Changed

- The plugin is now a part of the
  [Plugin-DCAPI2](https://github.com/iceman50/Plugin-DCAPI2) repository, and is built
  and packed with its CMake files.
- The window is new, made with Qt 6 in place of DWT, and its title has the version of
  the plugin. On Windows, Qt is inside the plugin and runs on a thread of its own, so
  the window never holds up the program. On Linux the plugin shares the Qt of the
  program.
- Ported from DC++ plugin API 8 to DCAPI2 2.0. The package is a `.dcext2` file.
- Messages are analyzed, and the log is written, on a thread of the plugin's own.
  Neither the program nor the window waits for it, and capture and the log go on
  while there is no window. When its queue is full, the plugin waits up to a second
  for room before it drops a message, so the login at a hub with thousands of users
  is captured whole.
- The plugin asks for the least that works: `net.tap`, `hub.read`, `hub.control`
  (only for `/raw`), `ui.menu`, and `ui.notify`. It does not ask for
  `net.tap.credentials`, so the program removes credentials before the plugin sees a
  line, and the plugin's own redaction stays on top of that.
- The plugin as a whole is distributed under the GNU GPL, version 3 or later,
  because the DCAPI2 SDK is. Some of its files remain available under version 2 or
  later.
- Setting keys are lower-case snake_case, as DCAPI2 requires. Values stored by
  earlier releases are not migrated.
- The window opens when the program reports that its interface is ready, if it was
  open the last time. A program without windows can still write the log file.
- NMDC lines are converted to UTF-8 from the character set that the hub uses, by its
  usual name (`windows-1251`) or the one that the program has for it
  (`1251 (ANSI - Cyrillic)`). The language of the XML catalog follows that of the
  program.
- Bloom-filter bytes are no longer guessed to be "the next message after the
  `HSND`": the program flags them as binary, and the plugin pairs that payload with
  the `HSND blom` line that announced it on the same hub connection. A flagged
  payload that nothing announced is shown as an opaque `BINARY-DATA` row. An NMDC
  search result (`$SR`) in a datagram is analyzed as text, although the program flags
  it as binary because of the `0x05` between its parts.
- `/raw` refuses a `|` unless the hub is known to be ADC, and never writes the text
  it sends to the log.
- The same warning is given once for each message, so that one mistake made hundreds
  of times does not push out the others.

### Removed

- DWT, the vendored SDK headers, the Makefile and the Visual Studio solution.
- The settings that the program showed in a dialog of its own. They were the same
  ones as in the preferences of the plugin, which checks them and shows what they
  do.
- The `/fetch` command and the `http` capability: the plugin no longer makes network
  requests.
- DHT traffic as a separate source, and its color; DCAPI2 reports hub, peer, and UDP
  traffic.
- The DC++ plugin API 8 build, the `.dcext` format, and the legacy `Packager`.

### Security

- The `log` setting could name a network share, a device or reserved name, an
  alternate data stream, or a path containing `..`, and the plugin appended to it and
  renamed it when rotating. Paths are now checked, a bare name goes to the plugin's
  data folder, the file is opened without following links, and directories and devices
  are refused.
- Text from other users could forge or reorder what the inspector and the list show:
  line and paragraph separators, C1 controls, and bidirectional formatting characters in
  payloads, nicknames, and hub names are now written out or replaced. So are control
  characters in the summaries of `$SetIcon`, `$SetLogo`, the hub URL commands,
  `$Avatar`, `$SA`, `$SP`, `$FILEGET`, and `$FILEDATA`.
- `$MyPass` was treated as a credential in one letter case only, and payloads of a
  named but opaque protocol family skipped the ADC and NMDC credential masks.
- A password response or `$MyPass` with white space in front of it was hidden in the
  raw line but not in the decoded fields. Such a line is now decoded as the command that
  it is, and marked as invalid.
- `protocol-definitions.xml` was measured and then read, so a file that grew in
  between escaped the 1 MiB limit.

### Fixed

- Fixed compound ADC feature-search selectors such as AirDC++'s `+TCP4-NAT0` being
  reported as malformed search parameters instead of separate required and excluded
  features.
- Fixed the NMDC `&#124;` escape (an escaped `|`) being decoded only when it was the
  last thing in a value.
- Fixed fields of more than 4 KiB being cut without saying so.
- Fixed summaries being cut in the middle of a character.
- Fixed the decoded inspector omitting its truncation notice when the limit fell
  within a character.
- Fixed unsupported `strftime` conversions in the timestamp format ending the program
  on Windows. A format is now checked first and falls back to the default.
- Fixed protocol names being matched by the rules of the process's locale (a Turkish
  one folds `I` to a dotless `i`).

## [1.01] - 2026-08-16

### Added

- Added detection for uHub's ADC `RTF0` rich-text chat extension and the
  `MSG` `RT1` formatting flag.
- Added decoding for the additive ADC `INF` `CT` client-type flags, including
  bot, registered user, operator, super user, hub owner, hub, and hidden types.
- Added detection for NMDC delimiter-only keep-alive messages, including the
  delimiter-stripped incoming form supplied by the host, and decoding for the
  status and capability flags in the `$MyINFO` connection-status byte.
- Added an opt-in setting to show sensitive protocol values in newly captured
  rows and protocol logs by disabling the default redaction policy.
- Added capture Address, Port, and Peer metadata to the decoded inspector.
- Added a Copy column submenu that copies the selected rows from any individual
  capture-table column while retaining the clipboard safety limit.
- Added independent 1–64 MiB preferences for pending capture-queue memory and
  clipboard output, retaining 4 MiB as the default for each safeguard.

### Changed

- Standardized UI-related namespaces by moving UI helpers under
  `protocol_analyzer::ui` and renamed the table-specific color subsystem to
  `Palette` because it also styles the decoded inspector. Existing
  customized colors migrate from the legacy `Table*` configuration keys.
- Changed UDP analysis to preserve UDP as the capture transport and classify
  payloads as ADC or NMDC only when complete protocol framing supplies enough
  evidence; ambiguous payloads remain Unknown.
- Preserved structurally valid unknown and vendor-specific ADC/NMDC datagrams
  through generic decoding so future commands are not discarded or mislabeled.
- Added inline documentation for the analyzer API, decoder architecture,
  framing decisions, trust boundaries, sensitive-span masking, bounded output,
  and opaque binary-payload handling.
- Changed warning and invalid Raw output to use the corresponding validation
  colors in both the capture table and decoded inspector.

### Security

- Redacts credential-shaped content in ambiguous UDP and unknown-protocol
  payloads without falsely assigning an ADC or NMDC family.
- Sanitizes host-provided Address, Port, and Peer values before inserting them
  into the inspector so control characters cannot create forged metadata rows.

### Fixed

- Fixed arbitrary or malformed UDP payloads being inferred as ADC by default or
  as NMDC from a leading character alone, while retaining recognition of
  correctly framed known, vendor-specific, and future protocol commands.
- Fixed the custom-title-bar Close glyph rendering with uneven diagonal arms.

## [1.00] - 2026-07-25

### Added

- Added bounded, read-only structural analysis for ADC routing forms and BASE
  commands, including `BINF`, `IINF`, `CSUP`, `HSUP`, searches, transfers,
  status, identity, chat, connection negotiation, and user commands.
- Added detection for ADC extensions documented by ADC-EXT: TIGR, BZIP, ZLIB,
  PING, DFAV, UCMD, BLOM, NATT, PFSR, KEYP, SUDP, TYPE, FEED, SEGA, ADCS,
  ONID, ASCH, and RDEX.
- Added structural decoding for ADC extension commands `GFA`, `RFA`, `NAT`,
  `RNT`, `ZON`, `ZOF`, `TPN`, `RSS`, and `PSR`.
- Added detection for AirDC++ ADC features and commands, including BAS0, UCM0,
  BLO0, ADC0, NAT0, SUD1, TCP4/TCP6, UDP4/UDP6, HBRI, MCN1, CPMI, CCPM,
  UBN1, `TCP`, `PMI`, `PBD`, `UBD`, and `UBN`.
- Added classification for documented NMDC commands and support features,
  including ADCGet, UserIP2, IN, TTH search/transfer variants, compression,
  ACTM, TLS, NAT, DHT, FailOver, operator extensions, and hub metadata.
- Added decoding for the newer NMDC `TTHS`, `SetIcon`, `SetLogo`, `NickRule`,
  `BadNick`, `SearchRule`, and `HubURL` command families.
- Added Command, Category, Summary, and redacted Raw columns, command/category
  filters, full-field searching, and a selection-driven decoded inspector.
- Added light and dark palettes covering protocol, direction, category,
  selection, header, and row colors, with live preview and reset controls.
- Added deterministic parser, adversarial-input, ABI, lifecycle, race, UI,
  redaction, packaging, import/export, hardening, and reproducibility tests.

### Changed

- Renamed the plugin and project from DevPlugin/DC Protocol Analyzer to
  Protocol Analyzer.
- Renamed the binary and packaged plugin entry to `ProtocolAnalyzer.dll`.
- Reset the public project version to 1.00 and assigned project author and
  copyright metadata to iceman50.
- Replaced the legacy DWT snapshot with LibDWT 0.883.1 and removed Boost.
- Standardized the supported release toolchain on MinGW-w64 x86-64 with
  deterministic Debug and Release packages plus split GNU debug information.
- Moved protocol parsing out of network callbacks and into the bounded UI drain
  path so capture callbacks remain observational and low latency.

### Security

- Redacts ADC private IDs, password responses, SUDP keys, NMDC passwords,
  credential-like vendor commands, and compressed payloads before display,
  clipboard use, retained history, or persistent logging.
- Treats ZLIB/ZPipe/SUDP payloads as opaque and never decompresses or executes
  captured network data.
- Limits analyzer input, decoded fields, field sizes, warnings, summaries,
  inspector output, queued traffic, retained history, clipboard data, log
  batches, HTTP request tracking, and regex complexity.
- Hardened plugin load/unload rollback, callback draining, registry races,
  incomplete host interfaces, null ABI inputs, duplicate registrations, and
  exceptions crossing the plugin boundary.
- Restricted `/fetch` to bounded HTTP(S) requests and stopped retaining
  response bodies that the plugin does not consume.
- Hardened UTF-8 logging, field escaping, rotation, archive creation, source
  allowlisting, reparse-point checks, atomic replacement, PE validation,
  package checksums, and build provenance.

### Fixed

- Fixed owner-data rows occasionally remaining invisible after clearing the
  monitor by resetting the viewport, item count, and repaint state.
- Fixed filter clearing, invalid regular-expression feedback, independent text
  and regex matching, and stale queued rows reappearing after Clear.
- Fixed log-path updates so they apply without reopening the monitor.
- Fixed dark-mode checkbox/group captions, combo-box faces, DPI padding, and
  clipped text descenders.
- Fixed LibDWT MinGW warnings and hardened Windows-boundary behavior for
  application lifetime, clipboard ownership, timers, dialogs, GDI buffering,
  DPI, accessibility, tables, combo boxes, and callback containment.
- Fixed plugin loading in hosts without an active version-6 common-controls
  context by resolving TaskDialog APIs at runtime.
- Fixed reproducible stripped DLL/debug-companion timestamps after GNU objcopy.

## [Legacy DevPlugin 1.41] - 2026-07-25

### Added

- Added bounded ADC/NMDC decoding with generic vendor-command fallback.
- Added decoded columns, filters, inspector fields, validation warnings, and
  redacted raw-message presentation.
- Added authentication/private-ID/compressed-payload redaction across every
  presentation and persistence surface.
- Added deterministic adversarial parser tests and decoded-rendering ABI/UI
  smoke coverage.

### Changed

- Kept parsing off network callback threads and imposed strict resource limits.
- Removed the eager `TaskDialogIndirect` import and normalized PE timestamps
  after GNU objcopy.
