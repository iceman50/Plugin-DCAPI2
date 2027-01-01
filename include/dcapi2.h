/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * DCAPI2: a plugin API for Direct Connect clients (version 2.0), for the .dcext2 package format.
 *
 * A plugin is a shared library (DLL or .so) that exports exactly three functions:
 *
 *     dcapi2_plugin_describe   what the plugin is and what it asks for (no side effects)
 *     dcapi2_plugin_start      the host hands over its function table; the plugin subscribes and registers
 *     dcapi2_plugin_stop       the plugin releases its own resources
 *
 * The host exports nothing. Every call goes through the dcapi2_host table, and every call takes the
 * dcapi2_session of the calling plugin as its first argument.
 *
 * Rules that hold for the whole API:
 *
 *  - Text is UTF-8 and length-delimited (dcapi2_str). Strings the host hands out are also NUL-terminated
 *    (data[len] == 0), but a plugin must not rely on that for strings it hands to the host.
 *  - Nothing is borrowed beyond a call. A string, byte span or struct a callback receives is valid until
 *    the callback returns. A plugin that needs it later copies it.
 *  - Objects (hubs, users, peer connections, subscriptions, commands, requests) are named by dcapi2_id
 *    values. An ID that no longer names an object gives DCAPI2_E_STALE; it never crashes the host.
 *    Queue items are named by their target path.
 *  - Every struct that crosses the boundary begins with `uint32_t size`. The caller fills it with the
 *    size of the struct it was built with; the callee reads and writes only what that size covers, so
 *    structs can grow in later minor versions.
 *  - Observers, timers, commands and HTTP callbacks run with no host lock held. An interceptor is called on
 *    the thread that produced the event; for a line the program sends (net.hub.out, net.peer.out) that thread
 *    can be inside the program's list of hubs, so an interceptor must be quick and must not wait for another
 *    thread. It may call host functions. Callbacks must not throw C++ exceptions or longjmp through the
 *    host, and must not block for long.
 *  - Threads: observers, HTTP callbacks and timers run on a thread the host owns for the plugin (the
 *    "dispatcher thread"; one callback at a time, in order). Interceptors run on the thread that produced
 *    the event (a socket thread or the UI thread). Commands and menu callbacks run on the UI thread.
 *    Host functions may be called from any thread.
 *  - Capabilities are declared in the plugin's manifest, shown to the user at install time and checked
 *    at every call (DCAPI2_E_DENIED). They are consent and an audit trail for well-behaved code, not a
 *    sandbox: a native plugin runs with the rights of the user.
 *
 * The header is C99 and C++, defines only DCAPI2_* macros and dcapi2_* names, and needs a 64-bit target.
 */

#ifndef DCAPI2_H
#define DCAPI2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DCAPI2_MAJOR 2u
#define DCAPI2_MINOR 0u

#if defined(_WIN32)
# define DCAPI2_EXPORT __declspec(dllexport)
#elif defined(__GNUC__)
# define DCAPI2_EXPORT __attribute__((visibility("default")))
#else
# define DCAPI2_EXPORT
#endif

/* Test whether a size-prefixed struct is large enough to hold a member. */
#define DCAPI2_HAS(ptr, type, member) \
	((ptr)->size >= offsetof(type, member) + sizeof(((type*)0)->member))

/* The layout below assumes LP64 or LLP64 (x64, arm64). */
typedef char dcapi2_static_assert_64bit[(sizeof(void*) == 8 && sizeof(size_t) == 8) ? 1 : -1];

/* ---- basic types ---------------------------------------------------------------------------- */

typedef struct dcapi2_session dcapi2_session;  /* one per loaded plugin; first argument of every host call */
typedef int32_t  dcapi2_status;                /* DCAPI2_OK (0) or a negative DCAPI2_E_* code */
typedef uint64_t dcapi2_id;                    /* opaque; 0 means none */

typedef struct dcapi2_str   { const char*    data; size_t len; } dcapi2_str;    /* UTF-8, length-delimited */
typedef struct dcapi2_bytes { const uint8_t* data; size_t len; } dcapi2_bytes;

/* ---- status codes --------------------------------------------------------------------------- */

#define DCAPI2_OK            0
#define DCAPI2_E_FAIL       (-1)   /* unspecified failure */
#define DCAPI2_E_ARG        (-2)   /* an argument is invalid (bad key, bad size, misaligned buffer, ...) */
#define DCAPI2_E_DENIED     (-3)   /* the plugin does not hold the capability the call needs */
#define DCAPI2_E_STALE      (-4)   /* the ID no longer names an object (or never did) */
#define DCAPI2_E_BUFFER     (-5)   /* the buffer is too small; *needed holds the size required */
#define DCAPI2_E_LIMIT      (-6)   /* a limit was reached (subscriptions, requests, queue, value size, call rate, ...) */
#define DCAPI2_E_NOTFOUND   (-7)   /* no such key, hub, user or queue item */
#define DCAPI2_E_UNSUPPORTED (-8)  /* this host does not offer the feature (for example the UI in the daemon) */
#define DCAPI2_E_STATE      (-9)   /* the plugin is not in a state that allows the call (for example stopping) */
#define DCAPI2_E_EXISTS    (-10)   /* the name is taken (for example a command another plugin registered) */
#define DCAPI2_E_TYPE      (-11)   /* the stored value has another type than the one asked for */

/* ---- capabilities (manifest names in comments) ---------------------------------------------- */

#define DCAPI2_CAP_CHAT_READ         (1ull << 0)   /* chat.read: see chat and private messages */
#define DCAPI2_CAP_CHAT_WRITE        (1ull << 1)   /* chat.write: send chat, private and local messages */
#define DCAPI2_CAP_CHAT_INTERCEPT    (1ull << 2)   /* chat.intercept: drop, change and decorate chat */
#define DCAPI2_CAP_NET_TAP           (1ull << 3)   /* net.tap: watch protocol traffic (credentials redacted) */
#define DCAPI2_CAP_NET_TAP_CREDENTIALS (1ull << 4) /* net.tap.credentials: see traffic without redaction */
#define DCAPI2_CAP_NET_INTERCEPT     (1ull << 5)   /* net.intercept: drop and change protocol traffic; send on peer connections */
#define DCAPI2_CAP_NET_UDP_SEND      (1ull << 6)   /* net.udp.send: send UDP datagrams */
#define DCAPI2_CAP_HUB_READ          (1ull << 7)   /* hub.read: list hubs, look up users */
#define DCAPI2_CAP_HUB_CONTROL       (1ull << 8)   /* hub.control: connect and close hubs, send protocol commands, emulate commands from a hub */
#define DCAPI2_CAP_QUEUE_READ        (1ull << 9)   /* queue.read: look at the download queue */
#define DCAPI2_CAP_QUEUE_WRITE       (1ull << 10)  /* queue.write: add, remove and prioritize downloads */
#define DCAPI2_CAP_HTTP              (1ull << 11)  /* http: HTTPS downloads from the hosts the manifest lists */
#define DCAPI2_CAP_CORE_STATS        (1ull << 12)  /* core.stats: read the statistics snapshot */
#define DCAPI2_CAP_UI_MENU           (1ull << 13)  /* ui.menu: add menu items */
#define DCAPI2_CAP_UI_VIEW           (1ull << 14)  /* ui.view: open log views */
#define DCAPI2_CAP_UI_NOTIFY         (1ull << 15)  /* ui.notify: notifications and sounds */
#define DCAPI2_CAP_UI_NATIVE         (1ull << 16)  /* ui.native: native window handles of the host */

/* ---- logging -------------------------------------------------------------------------------- */

#define DCAPI2_LOG_DEBUG   0
#define DCAPI2_LOG_INFO    1
#define DCAPI2_LOG_WARNING 2
#define DCAPI2_LOG_ERROR   3

/* ---- events --------------------------------------------------------------------------------- */

enum {
	DCAPI2_EV_NONE = 0,

	/* dcapi2_chat_event. Observe: chat.read. Intercept: chat.intercept. */
	DCAPI2_EV_CHAT_IN = 1,        /* a public chat message arrived */
	DCAPI2_EV_CHAT_OUT = 2,       /* the user sends a public chat message */
	DCAPI2_EV_PM_IN = 3,          /* a private message arrived */
	DCAPI2_EV_PM_OUT = 4,         /* the user sends a private message */

	/* dcapi2_decorate_event. Intercept only (chat.intercept): add styles and links to a message about to be shown. */
	DCAPI2_EV_CHAT_DECORATE = 5,

	/* dcapi2_net_event. Observe: net.tap. Intercept: net.intercept. */
	DCAPI2_EV_NET_HUB_IN = 6,
	DCAPI2_EV_NET_HUB_OUT = 7,
	DCAPI2_EV_NET_PEER_IN = 8,
	DCAPI2_EV_NET_PEER_OUT = 9,
	DCAPI2_EV_NET_UDP_IN = 10,
	DCAPI2_EV_NET_UDP_OUT = 11,

	/* dcapi2_hub_info (hub.*) and dcapi2_user_info (user.*). Observe: hub.read. */
	DCAPI2_EV_HUB_ONLINE = 12,
	DCAPI2_EV_HUB_OFFLINE = 13,
	DCAPI2_EV_USER_ONLINE = 14,
	DCAPI2_EV_USER_OFFLINE = 15,

	/* dcapi2_queue_info. Observe: queue.read. */
	DCAPI2_EV_QUEUE_ADDED = 16,
	DCAPI2_EV_QUEUE_MOVED = 17,
	DCAPI2_EV_QUEUE_REMOVED = 18,
	DCAPI2_EV_QUEUE_FINISHED = 19,

	/* dcapi2_timer_event. Observe, no capability. */
	DCAPI2_EV_TIMER_SECOND = 20,
	DCAPI2_EV_TIMER_MINUTE = 21,

	/* dcapi2_ui_event. A state: a plugin that subscribes after the interface is up gets it at once. */
	DCAPI2_EV_UI_READY = 22,

	/* dcapi2_config_event. Observe, no capability: the user changed one of the plugin's settings. */
	DCAPI2_EV_CONFIG_CHANGED = 23,

	/* dcapi2_dropped_event. Cannot be subscribed to. When the plugin's observer queue was full and events were lost, the
	   callback of an observer that lost one is called with this number once the queue has room again: every observer
	   callback has to look at its `event` argument, and a callback that handles one kind of event must ignore this one. */
	DCAPI2_EV_DROPPED = 24,

	DCAPI2_EV_COUNT
};

/* What an interceptor answers. */
#define DCAPI2_PASS     0   /* carry on as if nothing happened */
#define DCAPI2_CONSUME  1   /* the plugin handled it: drop the message, line or datagram */
#define DCAPI2_REPLACE  2   /* use the text or bytes the plugin set on the context */

/* Event flags (dcapi2_chat_event.flags and dcapi2_net_event.flags). */
#define DCAPI2_CHATF_THIRD_PERSON 0x01u   /* "/me" style message */
#define DCAPI2_CHATF_RICH_TEXT    0x02u   /* the text is RTF0 (markdown subset) */
#define DCAPI2_CHATF_SYSTEM       0x04u   /* decorate only: the line is the program's own text, not a user's message */

#define DCAPI2_NETF_BINARY        0x01u   /* the payload is binary, not a text line */
#define DCAPI2_NETF_TRUNCATED     0x02u   /* the payload was cut to the subscription's cap; original_len has the real size */
#define DCAPI2_NETF_REDACTED      0x04u   /* credentials were removed from the line */
#define DCAPI2_NETF_TLS           0x08u   /* the transport is encrypted */
#define DCAPI2_NETF_OUT           0x10u   /* the host sent it (otherwise it was received) */

/* Protocols. */
#define DCAPI2_PROTO_UNKNOWN 0
#define DCAPI2_PROTO_ADC     1
#define DCAPI2_PROTO_NMDC    2

/* Channels of a network event. */
#define DCAPI2_NET_HUB  1
#define DCAPI2_NET_PEER 2
#define DCAPI2_NET_UDP  3

typedef struct dcapi2_chat_event {
	uint32_t   size;
	uint32_t   flags;      /* DCAPI2_CHATF_* */
	dcapi2_id  hub;        /* the hub the message belongs to */
	dcapi2_id  user;       /* sender (chat.in, pm.in) or recipient (pm.out); 0 if unknown */
	dcapi2_str nick;       /* nick of that user ("" if unknown); for chat.out the user's own nick */
	dcapi2_str text;       /* UTF-8 */
} dcapi2_chat_event;

typedef struct dcapi2_decorate_event {
	uint32_t   size;
	uint32_t   flags;
	dcapi2_id  hub;
	dcapi2_id  user;
	dcapi2_str nick;
	dcapi2_str text;       /* the plain text; offsets in the context calls are UTF-8 byte offsets into it */
} dcapi2_decorate_event;

typedef struct dcapi2_net_event {
	uint32_t     size;
	uint32_t     flags;       /* DCAPI2_NETF_* */
	int32_t      channel;     /* DCAPI2_NET_* */
	int32_t      protocol;    /* DCAPI2_PROTO_* */
	dcapi2_id    hub;         /* hub channel: the hub */
	dcapi2_id    peer;        /* peer channel: the connection */
	uint32_t     port;        /* remote port (peer, udp) or the hub's port */
	uint32_t     reserved;
	uint64_t     original_len;/* length before the cap; equals payload.len unless TRUNCATED */
	dcapi2_str   ip;          /* remote address ("" if not known) */
	dcapi2_str   encoding;    /* "utf-8", or the charset of an NMDC hub (the payload is in that charset) */
	dcapi2_bytes payload;     /* one protocol line without its terminator, or one datagram */
} dcapi2_net_event;

#define DCAPI2_HUBF_OP        0x01u   /* the user has operator rights on this hub */
#define DCAPI2_HUBF_SECURE    0x02u   /* TLS */
#define DCAPI2_HUBF_CONNECTED 0x04u   /* logged in */

typedef struct dcapi2_hub_info {
	uint32_t   size;
	uint32_t   flags;         /* DCAPI2_HUBF_* */
	dcapi2_id  id;
	int32_t    protocol;      /* DCAPI2_PROTO_* */
	uint32_t   port;
	uint32_t   users;         /* users known on the hub */
	uint32_t   reserved;
	dcapi2_str url;
	dcapi2_str ip;
	dcapi2_str name;          /* hub name */
	dcapi2_str nick;          /* the user's own nick on the hub */
} dcapi2_hub_info;

#define DCAPI2_USERF_OP       0x01u   /* the user is an operator on that hub */
#define DCAPI2_USERF_BOT      0x02u
#define DCAPI2_USERF_SELF     0x04u   /* the user is the local user */

typedef struct dcapi2_user_info {
	uint32_t   size;
	uint32_t   flags;         /* DCAPI2_USERF_* */
	dcapi2_id  id;
	dcapi2_id  hub;
	int32_t    protocol;
	uint32_t   sid;           /* ADC session ID on the hub, 0 for NMDC */
	dcapi2_str nick;
	dcapi2_str cid;           /* base32 */
	dcapi2_str hub_url;
	dcapi2_str ip;            /* the user's address if the hub reports it */
} dcapi2_user_info;

typedef struct dcapi2_peer_info {
	uint32_t   size;
	uint32_t   flags;         /* DCAPI2_NETF_TLS is set for an encrypted connection */
	dcapi2_id  id;
	dcapi2_id  user;          /* 0 until the peer is identified */
	int32_t    protocol;
	uint32_t   port;
	dcapi2_str ip;
} dcapi2_peer_info;

#define DCAPI2_QUEUEF_FILE_LIST 0x01u

typedef struct dcapi2_queue_info {
	uint32_t   size;
	uint32_t   flags;         /* DCAPI2_QUEUEF_* */
	uint64_t   file_size;
	uint64_t   downloaded;    /* bytes so far */
	int32_t    priority;      /* 0 paused, 1 lowest ... 5 highest */
	uint32_t   sources;       /* users known to have the file */
	dcapi2_str target;        /* the final location; the identity of the item */
	dcapi2_str location;      /* where the data is now (the temporary file until it finishes) */
	dcapi2_str tth;           /* base32 root, "" for file lists */
	dcapi2_str source;        /* queue.moved: the previous target */
} dcapi2_queue_info;

typedef struct dcapi2_timer_event {
	uint32_t size;
	uint32_t reserved;
	uint64_t tick;            /* milliseconds since the host started */
	uint64_t utc;             /* seconds since 1970 */
} dcapi2_timer_event;

#define DCAPI2_UIF_WIN32 0x01u
#define DCAPI2_UIF_QT6   0x02u

typedef struct dcapi2_ui_event {
	uint32_t size;
	uint32_t flags;           /* DCAPI2_UIF_*: which native extension the host offers */
} dcapi2_ui_event;

typedef struct dcapi2_config_event {
	uint32_t   size;
	uint32_t   reserved;
	dcapi2_str key;           /* the key that changed; "" when several did */
} dcapi2_config_event;

typedef struct dcapi2_dropped_event {
	uint32_t size;
	uint32_t reserved;
	uint64_t dropped;         /* events lost since the last report */
	uint64_t total;           /* events lost since the plugin started */
} dcapi2_dropped_event;

/* Context of an interceptor call. The plugin uses it while the callback runs; the host copies what it is given. */
typedef struct dcapi2_intercept_ctx dcapi2_intercept_ctx;
struct dcapi2_intercept_ctx {
	uint32_t size;
	uint32_t reserved;
	/* chat and private message events: the replacement text (answer DCAPI2_REPLACE). */
	dcapi2_status (*set_text)(dcapi2_intercept_ctx*, dcapi2_str text);
	/* network events: the replacement payload (answer DCAPI2_REPLACE). */
	dcapi2_status (*set_bytes)(dcapi2_intercept_ctx*, dcapi2_bytes data);
	/* chat.decorate: give [start, end) a style (DCAPI2_STYLE_*; arg is 0xRRGGBB for the color styles). */
	dcapi2_status (*style)(dcapi2_intercept_ctx*, uint32_t start, uint32_t end, int32_t style, uint32_t arg);
	/* chat.decorate: make [start, end) a link. Only http, https, magnet, dchub, nmdcs, adc and adcs targets are accepted. */
	dcapi2_status (*link)(dcapi2_intercept_ctx*, uint32_t start, uint32_t end, dcapi2_str url);
	/* chat.decorate: replace [start, end) with other plain text. */
	dcapi2_status (*replace_range)(dcapi2_intercept_ctx*, uint32_t start, uint32_t end, dcapi2_str text);
};

#define DCAPI2_STYLE_BOLD       1
#define DCAPI2_STYLE_ITALIC     2
#define DCAPI2_STYLE_STRIKE     3
#define DCAPI2_STYLE_CODE       4
#define DCAPI2_STYLE_COLOR      5   /* arg: 0xRRGGBB */
#define DCAPI2_STYLE_BACKGROUND 6   /* arg: 0xRRGGBB */

/* Callbacks. */
typedef void (*dcapi2_observer_fn)(dcapi2_session*, void* user, int32_t event, const void* payload);
typedef int32_t (*dcapi2_intercept_fn)(dcapi2_session*, void* user, int32_t event, const void* payload,
	dcapi2_intercept_ctx* ctx);

typedef struct dcapi2_observe_opts {
	uint32_t size;
	uint32_t flags;
	uint32_t max_payload;     /* network events: bytes of payload to deliver; 0 for the default of 64 KiB (at most 1 MiB) */
	uint32_t reserved;
} dcapi2_observe_opts;

/* ---- commands ------------------------------------------------------------------------------- */

typedef struct dcapi2_command_ctx {
	uint32_t   size;
	uint32_t   reserved;
	dcapi2_id  hub;           /* the hub (in a hub window, and in a private chat: the hub of the other user) */
	dcapi2_id  user;          /* the other user of a private chat; 0 in a hub window */
	dcapi2_str name;          /* the command as typed, lower case, without the slash */
	dcapi2_str args;          /* the rest of the line, trimmed */
} dcapi2_command_ctx;

typedef void (*dcapi2_command_fn)(dcapi2_session*, void* user, const dcapi2_command_ctx*);

/* ---- host information ----------------------------------------------------------------------- */

#define DCAPI2_HOSTF_UI      0x01u   /* a user interface is present (the daemon has none) */
#define DCAPI2_HOSTF_DAEMON  0x02u

typedef struct dcapi2_host_info {
	uint32_t   size;
	uint32_t   flags;         /* DCAPI2_HOSTF_* */
	uint32_t   api_major;
	uint32_t   api_minor;
	dcapi2_str host_name;     /* the name of the program */
	dcapi2_str host_version;
	dcapi2_str platform;      /* pe-x64, pe-arm64, elf-x64 or elf-arm64 */
	dcapi2_str locale;        /* IETF language tag of the user interface */
	dcapi2_str install_dir;   /* where the plugin's files are (with a trailing separator) */
	dcapi2_str data_dir;      /* a folder the plugin may write to (with a trailing separator) */
	/* All strings stay valid until the plugin is stopped. */
} dcapi2_host_info;

typedef struct dcapi2_core_stats {
	uint32_t size;
	uint32_t reserved;
	uint64_t uptime_s;
	uint64_t share_bytes;
	uint64_t share_files;
	uint64_t total_downloaded;   /* bytes, since the settings were created */
	uint64_t total_uploaded;
	uint64_t download_speed;     /* bytes per second now */
	uint64_t upload_speed;
	uint32_t hubs;               /* connected hubs */
	uint32_t hubs_op;
	uint32_t downloads_running;
	uint32_t uploads_running;
	uint32_t upload_slots_used;
	uint32_t upload_slots_total;
	uint32_t queue_items;
	uint32_t reserved2;
} dcapi2_core_stats;

/* ---- HTTP ----------------------------------------------------------------------------------- */

typedef struct dcapi2_http_result {
	uint32_t     size;
	int32_t      status;      /* the HTTP status, 0 if there was no response */
	dcapi2_status error;      /* DCAPI2_OK or the reason the request failed */
	uint32_t     reserved;
	uint64_t     total;       /* bytes received */
	dcapi2_str   message;     /* an explanation of an error */
	dcapi2_bytes body;        /* the body, when the request had no save_path (valid until the callback returns) */
} dcapi2_http_result;

/* Called on the plugin's dispatcher thread when the request has finished (or failed, or was canceled with http_cancel).
   A plugin that stops cancels its requests without a call: what `user` points to is the plugin's to release then. */
typedef void (*dcapi2_http_done_fn)(dcapi2_session*, void* user, dcapi2_id request, const dcapi2_http_result*);

typedef struct dcapi2_http_request {
	uint32_t            size;
	uint32_t            flags;
	dcapi2_str          url;        /* https only; the host must be one of the manifest's HttpHosts */
	dcapi2_str          save_path;  /* optional: a file name inside the plugin's data folder to save the body to */
	uint64_t            max_bytes;  /* 0 for the default (16 MiB; at most 64 MiB) */
	dcapi2_http_done_fn done;
	void*               user;
} dcapi2_http_request;

/* ---- the host function table ---------------------------------------------------------------- */

typedef struct dcapi2_host {
	uint32_t size;            /* bytes of this table the host implements: test DCAPI2_HAS(host, dcapi2_host, member) */
	uint32_t major;
	uint32_t minor;
	uint32_t reserved;

	/* general */
	dcapi2_status (*host_info)(dcapi2_session*, dcapi2_host_info* out);
	void          (*log)(dcapi2_session*, int32_t level, dcapi2_str text);
	/* An optional feature by name ("dcapi2.ui", "dcapi2.ui.win32"). NULL when the host does not offer it
	   or the plugin lacks the capability. min_version is the lowest version of the extension's table. */
	const void*   (*extension)(dcapi2_session*, const char* name, uint32_t min_version);
	/* Whether another plugin (by UUID) is running. */
	dcapi2_status (*plugin_running)(dcapi2_session*, dcapi2_str uuid, int32_t* running);

	/* events */
	dcapi2_status (*observe)(dcapi2_session*, int32_t event, const dcapi2_observe_opts* opts,
		dcapi2_observer_fn fn, void* user, dcapi2_id* subscription);
	dcapi2_status (*intercept)(dcapi2_session*, int32_t event, dcapi2_intercept_fn fn, void* user,
		dcapi2_id* subscription);
	dcapi2_status (*unsubscribe)(dcapi2_session*, dcapi2_id subscription);

	/* commands typed in chat as /name args */
	dcapi2_status (*register_command)(dcapi2_session*, dcapi2_str name, dcapi2_str help, dcapi2_command_fn fn,
		void* user, dcapi2_id* command);
	dcapi2_status (*unregister_command)(dcapi2_session*, dcapi2_id command);

	/* settings of the plugin (keys: 1 to 64 characters of a-z 0-9 _ . -; strings up to 64 KiB, 256 keys).
	   cfg_get_str writes the value and a terminating NUL into buf; *needed is the size with the NUL, whether the
	   buffer was big enough (DCAPI2_OK) or not (DCAPI2_E_BUFFER). */
	dcapi2_status (*cfg_get_str)(dcapi2_session*, dcapi2_str key, char* buf, size_t cap, size_t* needed);
	dcapi2_status (*cfg_get_i64)(dcapi2_session*, dcapi2_str key, int64_t* out);
	dcapi2_status (*cfg_get_bool)(dcapi2_session*, dcapi2_str key, int32_t* out);
	dcapi2_status (*cfg_set_str)(dcapi2_session*, dcapi2_str key, dcapi2_str value);
	dcapi2_status (*cfg_set_i64)(dcapi2_session*, dcapi2_str key, int64_t value);
	dcapi2_status (*cfg_set_bool)(dcapi2_session*, dcapi2_str key, int32_t value);
	dcapi2_status (*cfg_remove)(dcapi2_session*, dcapi2_str key);

	/* hubs and users (hub.read; the ones that change something: hub.control or chat.write) */
	dcapi2_status (*hub_list)(dcapi2_session*, dcapi2_id* ids, size_t cap, size_t* count);
	dcapi2_status (*hub_find)(dcapi2_session*, dcapi2_str url, dcapi2_id* hub);
	dcapi2_status (*hub_info)(dcapi2_session*, dcapi2_id hub, void* buf, size_t cap, size_t* needed);
	/* Opens a hub window and returns at once: *hub is set to 0, and the hub appears with DCAPI2_EV_HUB_ONLINE. It needs a
	   user interface (DCAPI2_E_UNSUPPORTED in the daemon). The hub opens as when the user opens it, with the nick and
	   password of a favorite hub that has the address, or else the user's own. `nick` is reserved: it must be valid text,
	   and DCAPI2 2.0 does not use it. At most 20 hubs are opened in 10 seconds by one plugin (DCAPI2_E_LIMIT). */
	dcapi2_status (*hub_connect)(dcapi2_session*, dcapi2_str url, dcapi2_str nick, dcapi2_id* hub);
	dcapi2_status (*hub_close)(dcapi2_session*, dcapi2_id hub);
	/* One line, without its separator; the host adds it. Calls that send (hub_send_raw, hub_emulate, chat_send, pm_send,
	   peer_send and udp_send) share a limit of 100 a second for each plugin: past it they return DCAPI2_E_LIMIT, and the
	   plugin waits a little and tries again. A refused call has sent nothing. */
	dcapi2_status (*hub_send_raw)(dcapi2_session*, dcapi2_id hub, dcapi2_bytes line);
	/* Handles `line` as if the hub had sent it, without offering the line itself as a net.hub.in event. The line is one
	   line as the hub sends it, in bytes (the bytes of an NMDC line are in the hub's encoding, and may hold control
	   characters, as the flag of a $MyINFO does), without its separator. The call returns at once: the line is handled
	   on the hub's own thread soon after (a hub that is closed first drops it). Observers see what comes of it (a chat
	   message, say); interceptors are not called for that, or for what the program sends in answer. */
	dcapi2_status (*hub_emulate)(dcapi2_session*, dcapi2_id hub, dcapi2_bytes line);
	dcapi2_status (*user_find)(dcapi2_session*, dcapi2_str cid, dcapi2_str hub_url, dcapi2_id* user);
	dcapi2_status (*user_info)(dcapi2_session*, dcapi2_id user, void* buf, size_t cap, size_t* needed);

	/* chat (chat.write) */
	dcapi2_status (*chat_send)(dcapi2_session*, dcapi2_id hub, dcapi2_str text, uint32_t flags);
	dcapi2_status (*chat_local)(dcapi2_session*, dcapi2_id hub, dcapi2_str text, int32_t kind);
	dcapi2_status (*pm_send)(dcapi2_session*, dcapi2_id user, dcapi2_str text, uint32_t flags);

	/* peer connections (net.tap to look, net.intercept to send or close). peer_send sends one line, without its separator:
	   DCAPI2_E_ARG if it holds the separator, or an ADC line is not a command; DCAPI2_E_STATE if the state of the connection
	   does not allow that ADC command (nothing is sent); DCAPI2_E_DENIED on the connection of a Private Send transfer, and for
	   the records of Private Send (CPFT) on any. */
	dcapi2_status (*peer_info)(dcapi2_session*, dcapi2_id peer, void* buf, size_t cap, size_t* needed);
	dcapi2_status (*peer_send)(dcapi2_session*, dcapi2_id peer, dcapi2_bytes line);
	dcapi2_status (*peer_close)(dcapi2_session*, dcapi2_id peer, int32_t graceless);
	dcapi2_status (*udp_send)(dcapi2_session*, dcapi2_str ip, uint32_t port, dcapi2_bytes data);

	/* the download queue; an item is named by its target path: an absolute path, or one relative to the user's download
	   folder (a plugin cannot read where that is). queue_add_file only takes a target inside the download folder, with no
	   way out through ".." or links (DCAPI2_E_ARG). queue_add_file and queue_add_list share a limit of 100 in 10 seconds
	   for each plugin (DCAPI2_E_LIMIT). The flags of queue_add_list are reserved and must be 0 (DCAPI2_E_ARG otherwise). */
	dcapi2_status (*queue_info)(dcapi2_session*, dcapi2_str target, void* buf, size_t cap, size_t* needed);
	dcapi2_status (*queue_add_file)(dcapi2_session*, dcapi2_str tth, uint64_t size, dcapi2_str target);
	dcapi2_status (*queue_add_list)(dcapi2_session*, dcapi2_id user, uint32_t flags);
	dcapi2_status (*queue_remove)(dcapi2_session*, dcapi2_str target);
	/* priority: 0 (paused) to 5 (highest), as in dcapi2_queue_info. */
	dcapi2_status (*queue_set_priority)(dcapi2_session*, dcapi2_str target, int32_t priority);
	/* In: *paused is 1 to pause the item, 0 to let a paused item run again (at normal priority; an item that is
	   not paused is left alone). Out: *paused is 1 if the item is paused now. */
	dcapi2_status (*queue_pause)(dcapi2_session*, dcapi2_str target, int32_t* paused);

	/* statistics (core.stats) */
	dcapi2_status (*core_stats)(dcapi2_session*, dcapi2_core_stats* out);

	/* HTTP (http) */
	dcapi2_status (*http_get)(dcapi2_session*, const dcapi2_http_request* request, dcapi2_id* id);
	dcapi2_status (*http_cancel)(dcapi2_session*, dcapi2_id id);
} dcapi2_host;

#define DCAPI2_CHAT_FLAG_THIRD_PERSON 0x01u   /* chat_send and pm_send: send as "/me"; the other bits are reserved and must be 0
                                                 (DCAPI2_E_ARG otherwise) */

/* chat_local kinds */
#define DCAPI2_LOCAL_CLIENT 0   /* general client text */
#define DCAPI2_LOCAL_STATUS 1   /* status line */
#define DCAPI2_LOCAL_SYSTEM 2   /* a system message */

/* ---- optional extension: dcapi2.ui (ui.menu, ui.view, ui.notify) ---------------------------- */

#define DCAPI2_EXT_UI "dcapi2.ui"

#define DCAPI2_MENU_PLUGINS  1   /* the Plugins menu of the main window */
#define DCAPI2_MENU_HUB      2   /* the context menu of a hub window */
#define DCAPI2_MENU_USER     3   /* the context menu of a user (list of users, chat names) */

typedef struct dcapi2_menu_ctx {
	uint32_t  size;
	uint32_t  reserved;
	dcapi2_id item;
	dcapi2_id hub;      /* DCAPI2_MENU_HUB and DCAPI2_MENU_USER: the hub the menu belongs to */
	dcapi2_id user;     /* DCAPI2_MENU_USER: the user the menu was opened on */
} dcapi2_menu_ctx;

typedef void (*dcapi2_menu_fn)(dcapi2_session*, void* user, const dcapi2_menu_ctx*);

typedef struct dcapi2_menu_item {
	uint32_t       size;
	int32_t        menu;      /* DCAPI2_MENU_* */
	dcapi2_str     label;
	dcapi2_str     icon;      /* optional: an image file in the plugin's install folder */
	dcapi2_menu_fn fn;
	void*          user;
} dcapi2_menu_item;

#define DCAPI2_SEV_INFO    0
#define DCAPI2_SEV_WARNING 1
#define DCAPI2_SEV_ERROR   2

typedef struct dcapi2_ui {
	uint32_t size;
	uint32_t version;   /* 1 */

	/* ui.menu */
	dcapi2_status (*menu_add)(dcapi2_session*, const dcapi2_menu_item* item, dcapi2_id* id);
	dcapi2_status (*menu_remove)(dcapi2_session*, dcapi2_id id);

	/* ui.notify */
	dcapi2_status (*notify)(dcapi2_session*, dcapi2_str title, dcapi2_str text);
	dcapi2_status (*play_sound)(dcapi2_session*, dcapi2_str file);

	/* ui.view: a read-only log tab owned by the plugin */
	dcapi2_status (*log_open)(dcapi2_session*, dcapi2_str title, dcapi2_id* view);
	dcapi2_status (*log_append)(dcapi2_session*, dcapi2_id view, int32_t severity, dcapi2_str line);
	dcapi2_status (*log_close)(dcapi2_session*, dcapi2_id view);
} dcapi2_ui;

/* ---- optional extension: dcapi2.ui.win32 (ui.native, Windows only) -------------------------- */

#define DCAPI2_EXT_UI_WIN32 "dcapi2.ui.win32"

typedef struct dcapi2_ui_win32 {
	uint32_t size;
	uint32_t version;   /* 1 */

	/* The HWND of the main window, or NULL. */
	void* (*main_window)(dcapi2_session*);
	/* Run fn(user) on the UI thread, later. Calls made before the plugin stops are run or dropped, never after. */
	dcapi2_status (*post)(dcapi2_session*, void (*fn)(void*), void* user);
} dcapi2_ui_win32;

/* ---- what the plugin exports ---------------------------------------------------------------- */

#define DCAPI2_PLUGIN_UNLOAD_SAFE 0x01u   /* after stop() no thread, hook or callback of the plugin remains: the host may unmap it */

typedef struct dcapi2_plugin_desc {
	uint32_t    size;          /* the host sets this to sizeof of its struct; the plugin writes no more than that */
	uint32_t    flags;         /* DCAPI2_PLUGIN_* */
	uint32_t    api_major;     /* DCAPI2_MAJOR the plugin was built with */
	uint32_t    api_minor;
	uint64_t    capabilities;  /* DCAPI2_CAP_* the plugin asks for; must not exceed the manifest's */
	const char* uuid;          /* the same as the manifest's, like "{c2a4d1c6-4f4b-4a0a-9a3c-5c27d2c3e1a1}" */
	const char* name;
	const char* version;       /* "1.2.3" */
} dcapi2_plugin_desc;

#ifndef DCAPI2_HOST   /* the host defines DCAPI2_HOST: it only calls these through pointers */
DCAPI2_EXPORT dcapi2_status dcapi2_plugin_describe(dcapi2_plugin_desc* out);
DCAPI2_EXPORT dcapi2_status dcapi2_plugin_start(dcapi2_session* session, const dcapi2_host* host);
DCAPI2_EXPORT void          dcapi2_plugin_stop(dcapi2_session* session);
#endif

typedef dcapi2_status (*dcapi2_plugin_describe_fn)(dcapi2_plugin_desc*);
typedef dcapi2_status (*dcapi2_plugin_start_fn)(dcapi2_session*, const dcapi2_host*);
typedef void          (*dcapi2_plugin_stop_fn)(dcapi2_session*);

#ifdef __cplusplus
}
#endif

#endif /* DCAPI2_H */
