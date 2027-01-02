# What Protocol Analyzer understands

The protocols, commands and extensions that [Protocol Analyzer](README.md) decodes, and how to add definitions to it. Whatever is not listed here is still shown, decoded as far as its form allows, and marked with a warning.

## ADC analysis

ADC headers are split into routing type and three-character action. This correctly distinguishes forms such as `BINF`, `IINF`, `CSUP`, `HSUP`, `DCTM`, and the remaining broadcast, client, direct, echo, feature, hub, info, and UDP routing variants.

The analyzer decodes ADC escaping, positional parameters, named fields, SIDs, CID/PID values, feature negotiation, feature routing, and support lists. Malformed escapes and invalid identifiers are reported rather than accepted silently.

### ADC BASE actions

Recognized BASE actions include:

| Area | Actions |
| --- | --- |
| Handshake and identity | `SUP`, `SID`, `INF` |
| Status and authentication | `STA`, `GPA`, `PAS`, `QUI` |
| Chat and commands | `MSG`, `CMD` |
| Search | `SCH`, `RES` |
| Connections | `CTM`, `RCM` |
| Transfers | `GET`, `GFI`, `SND` |

### ADC extensions

Protocol Analyzer recognizes the documented feature identifiers:

`TIGR`, `BZIP`, `ZLIF`, `ZLIG`, `PING`, `DFAV`, `UCMD`, `BLOM`, `BBS0`, `HIS0`, `NATT`, `PFSR`, `KEYP`, `SUDP`, `TYPE`, `FEED`, `SEGA`, `ADCS`, `ONID`, `ASCH`, and `RDEX`.

It structurally recognizes extension actions including:

`OID`, `OIR`, `GFA`, `RFA`, `NAT`, `RNT`, `ZON`, `ZOF`, `TPN`, `RSS`, `PSR`, `BBD`, `BBL`, `BBP`, and `HIS`.

Named-field decoding covers identity, application, slots, speeds, hub counts, IPv4/IPv6 addressing, search constraints, files and hashes, transfer ranges, user commands, Bloom filters, pinger information, redirect choices, encrypted UDP, feeds, typing state, partial sharing, bundle state, and chat-history replay.

#### BLOM binary transfers

The analyzer recognizes and validates the BLOM sequence: the hub's `IGET blom / 0 <bytes> BK<k> BH<h>` request and the client's `HSND blom / 0 <bytes> BK<k>` response. The opaque Bloom-filter bit array that follows the response reaches the plugin as a separate, host-flagged binary event.

The plugin remembers each `HSND blom` announcement per hub connection. The binary payload that follows it on that connection (within a few seconds) is shown as a `BLOM-DATA` row named "Bloom filter binary payload". Its inspector lists the announced and the observed byte count, flags a mismatch as a warning, and says whether the hub's `IGET` was seen (`IGET correlation: Matched` or `Not observed`). A binary payload that nothing announced stays a `BINARY-DATA` row.

The payload's bytes are never converted to text, logged, retained, displayed, or copied; only sizes are shown.

Reference: [ADC BLOM extension](https://adc.sourceforge.io/ADC-EXT.html#_blom_bloom_filter)

#### BBS0 bulletin boards

The analyzer recognizes `BBS0` feature negotiation and fully decodes board descriptors (`IBBD`), subscriptions and single-entry requests (`HBBL`), index entries and tombstones (`IBBL`), and post submission and withdrawal (`HBBP`). It labels board-specific fields, expands the `PE` permission mask, identifies BBS0 refusal codes, and validates required fields, routes, board names, integers, flags, CIDs, and 39-character TTH values.

`IBB0` post documents are decoded as their own canonical format. The analyzer checks field order and uniqueness, required author and subject metadata, escaping, header size, UTF-8 structure, and LF framing. When a complete document is captured, its bounded, sanitized body and byte count are shown separately and `RT1` is identified as the RTF0 markdown subset. The analyzer does not fetch post files or treat unverified index metadata as proof of authorship.

Reference: [ADC BBS0 extension](https://github.com/janvidar/adc-extensions/blob/main/ADC-bbs0-extension.md)

#### HIS0 chat history

The analyzer recognizes `HIS0` feature negotiation and decodes the history a hub replays after login:

- `HT` on a client's first `BINF`, the hub time to replay from, checked as decimal seconds and shown as a UTC date. It is flagged anywhere else, because a hub removes it before relaying;
- `TS` on main-chat `MSG` lines, the hub's own clock, shown as a UTC date;
- `HI1`, `NI`, and `ID` on replayed `IMSG` lines. The original sender's nickname and CID are labeled as asserted by the hub and not verified; and
- the `IHIS` end-of-replay command with its `CT` line count and optional `GP` flag.

Validation warnings cover `HI1` on a line that is not hub-to-client routed (a client could forge history that way), a replayed line without `TS` or `ID`, a malformed CID, non-decimal times, and a `HIS` command from anything but a hub. Times outside 1970-9999 are reported but not rendered as dates.

Reference: [ADC HIS0 extension](https://github.com/janvidar/adc-extensions/blob/main/ADC-his0-extension.md)

### Deployed ADC extension detection

The official extension registry and locally verified DC++/AirDC++/uHub implementations were reviewed for deployed extensions. Legacy protocol revisions are labeled by their wire meaning rather than attributed to a particular client. Detection includes:

- feature variants `BAS0`, `UCM0`, `BLO0`, `NAT0`, and `SUD1`, plus `ADC0` for legacy ADC-over-TLS (`ADCS/0.10`);
- transport features `TCP4`, `TCP6`, `UDP4`, and `UDP6`;
- `HBRI`, `MCN1`, `CPMI`, `CCPM`, and `UBN1`;
- uHub's `RTF0` rich-text chat extension, including the `MSG` `RT1` flag; and
- actions `TCP`, `PMI`, `PBD`, `UBD`, and `UBN`.

Reference: [uHub RTF0 implementation](https://github.com/janvidar/uhub/commit/caae5934c49a42fbade244a39cd3dd6beda19822)

## NMDC analysis

NMDC messages are split at bounded delimiters and classified by command, category, and extension. The parser handles chat framing, `$To:` private messages, `$MyINFO`, active/passive searches, search results, transfers, connection negotiation, login, user lists, operator commands, compression, hub metadata, and support negotiation.

### NMDC command coverage

| Area | Commands and families |
| --- | --- |
| Chat | Public chat, `$To:`, `$MCTo:` |
| Handshake/authentication | `$Lock`, `$Key`, `$Supports`, `$ValidateNick`, `$Hello`, `$Version`, `$GetPass`, `$MyPass`, `$LogedIn` |
| Identity and lists | `$MyINFO`, `$GetINFO`, `$NickList`, `$OpList`, `$BotList`, `$UserIP`, `$IN`, `$NickChange`, `$ClientNick`, `$GetCID`, `$CID`, `$ClientID` |
| Search | `$Search`, `$SR`, `$MultiSearch`, `$SA`, `$SP` |
| Connections | `$ConnectToMe`, `$RevConnectToMe`, `$MultiConnectToMe`, `$CTM`, `$RCTM`, `$DHTConnect`, `$Ping` |
| Transfers | `$Get`, `$Send`, `$FileLength`, `$Direction`, `$ADCGET`, `$ADCSND`, `$GetBlock`, `$GetZBlock`, `$UGetBlock`, `$UGetZBlock`, `$Sending` |
| Hub and operator | `$HubName`, `$HubTopic`, `$GetTopic`, `$SetTopic`, `$Kick`, `$Close`, `$ForceMove`, `$OpForceMove`, `$Ban`, `$TempBan`, `$UnBan`, `$GetBanList`, `$WhoIP`, `$Banned`, `$UserCommand`, `$FailOver` |
| Hub metadata/rules | `$BotINFO`, `$HubINFO`, `$SetIcon`, `$SetLogo`, `$NickRule`, `$BadNick`, `$SearchRule`, `$GetHubURL`, `$MyHubURL`, `$SetHubURL` |
| Compression | `$Z`, `$ZOn`, compressed block commands |
| Status/errors | `$BadPass`, `$HubIsFull`, `$ValidateDenide`, `$MaxedOut`, `$Failed`, `$Error`, `$Canceled` |
| NMDC 1.6 | `$PortTest`, `$FDCX`, `$FDCXH`, `$FDCXT`, `$FDCXR`, `$CCPM`, `$MSG`, `$FILE`, `$FILEGET`, `$FILEDATA`, `$FILENO`, `$Avatar` |

Additional legacy and vendor commands are classified when known and preserved through the generic decoder when unknown.

### NMDC extension detection

`$Supports` tokens are labeled for:

`ADCGet`, `BotList`, `UserIP2`, `BotINFO`, `HubINFO`, `HubTopic`, `IN`, `MCTo`, `NickChange`, `ClientNick`, `FeaturedNetworks`, `ZLine`, `ZPipe0`, `GetZBlock`, `ClientID`, `UserCommand`, `NoHello`, `ChatOnly`, `QuickList`, `TTHSearch`, `XmlBZList`, `MiniSlots`, `TTHL`, `TTHF`, `TTHS`, `ZLIG`, `ACTM`, `NoGetINFO`, `BZList`, `CHUNK`, `OpPlus`, `Feed`, `SaltPass`, `IPv4`, `IP64`, `TLS`, `NAT`, `DHT0`, `FailOver`, `NickRule`, `SearchRule`, `HubURL`, `NATIP6`, `PortTest`, `FDCX`, `CCPM`, and `Avatar`.

Reference: [NMDC protocol documentation](https://dc-protocols.github.io/NMDC.html)

### NMDC 1.6 additions

The analyzer decodes the commands that revision 1.6 of the NMDC specification added and checks them against it:

- `$PortTest`: a client's TCP, TLS, and UDP ports; the hub's `ip`, `ok`, `fail`, `udp`, and `busy` answers; and the 32-digit UDP probe token;
- FDCX wallet sharing: `$FDCX` (an address with the keyprint of the user's TLS certificate), `$FDCXH` (the hub's address and smallest tip it thanks for), `$FDCXT` (the transaction id of a tip), and `$FDCXR` (a relay token). Addresses are verified as lower-case bech32 or bech32m with an `fdcx1`, `tfdcx1`, or `rfdcx1` prefix and a valid checksum, and keyprints as `SHA256/` plus 52 Base32 characters;
- direct client-to-client private chat (`CCPM`): the hub's `$CCPM` refusal, channel messages (`$MSG`), file offers, requests, data, and refusals (`$FILE`, `$FILEGET`, `$FILEDATA`, `$FILENO`), and `$Close transfer`. The raw bytes that follow `$FILEDATA` are never decoded;
- `$Avatar`, the TTH of a user's avatar or the address of the hub's; and
- the `NATIP6`, `PortTest`, `FDCX`, `CCPM`, and `Avatar` `$Supports` tokens.

Reference: [NMDC specification](https://github.com/dc-protocols/nmdc/blob/main/NMDC.txt)

## XML protocol definitions

`protocol-definitions.xml` is read from the folder the plugin is installed in when the plugin starts. It contains the complete ADC and NMDC command catalog, advertised feature names, generic ADC field names, categories, and longer descriptions. Updating that file can add a new structurally decoded ADC or NMDC command without building the plugin again. Existing commands with specialized wire formats continue to use their bounded C++ semantic validators; an XML-only command is preserved with the analyzer's generic field decoder.

Definitions may contain locale-specific text while keeping wire codes stable:

```xml
<command code="XYZ" name="Example command" category="Extension"
         description="An example extension." routing="I">
  <translation language="de" name="Beispielbefehl"
               category="Erweiterung"
               description="Eine Beispielerweiterung." />
  <field code="AA" name="Example value" description="A named field." />
</command>
```

The loader selects the host's UI language, then its base language, then the catalog's `default-language`, with the element's own text as the final fallback. Translations are supported on commands, features, and fields. ADC `routing` is optional and limits an XML command to the listed `B`, `C`, `D`, `E`, `F`, `H`, `I`, or `U` route letters.

The XML is data only: declarations such as `DOCTYPE`, CDATA, processing instructions, external entities, duplicate definitions, unsupported protocol families, and invalid wire codes are rejected. Loading is atomic, and a missing or rejected startup catalog leaves the compiled safe definitions active.
