// SPDX-License-Identifier: GPL-3.0-or-later
// LUMEN DNS core: portable filtering logic (no ESP-IDF dependency).
// Compiles on the ESP32-S3 and on any host with a C99 compiler, so it can be
// unit tested on a laptop.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LUMEN_MAX_NAME 255

// ---------------------------------------------------------------- hashing --
// 64-bit FNV-1a over the normalised (lowercase, no trailing dot) name.
uint64_t lumen_hash64(const char *s, size_t len);

// Lowercases `in` into `out`, strips a trailing dot and surrounding spaces.
// Returns the output length, or 0 if the name is not a plausible domain.
size_t lumen_normalize(const char *in, size_t len, char *out, size_t out_size);

// -------------------------------------------------------------- hash sets --
// A sorted array of 64-bit hashes. Lookups are binary searches.
// Memory is supplied by the caller so the firmware can place it in PSRAM.
typedef struct {
    uint64_t *items;
    size_t count;
    size_t capacity;
} lumen_set_t;

void lumen_set_init(lumen_set_t *s, uint64_t *buf, size_t capacity);
// Appends a hash (unsorted). Returns false when full.
bool lumen_set_push(lumen_set_t *s, uint64_t h);
// Sorts and removes duplicates. Must run before lookups.
void lumen_set_finalize(lumen_set_t *s);
// Adds src to dst, both finalized. False (dst untouched) if it does not fit.
bool lumen_set_merge(lumen_set_t *dst, const lumen_set_t *src);
bool lumen_set_contains(const lumen_set_t *s, uint64_t h);

// True if `name` or any parent suffix of it is in the set
// ("a.b.example.com" checks a.b.example.com, b.example.com, example.com, com).
// `name` must already be normalised. If `matched` is non-NULL it receives the
// offset in `name` where the matching suffix starts.
bool lumen_set_match_suffix(const lumen_set_t *s, const char *name, size_t len,
                            size_t *matched);

// ----------------------------------------------------------- list parsing --
// Extracts the domain from one line of a public blocklist. Understands:
//   plain domains        example.com
//   wildcard             *.example.com
//   hosts files          0.0.0.0 example.com   /  127.0.0.1 example.com
//   adblock style        ||example.com^
// Comments (#, !) and blank lines return 0. Output is normalised.
size_t lumen_parse_list_line(const char *line, size_t len, char *out, size_t out_size);

// Incremental line splitter for streamed HTTP bodies.
typedef void (*lumen_line_cb)(const char *line, size_t len, void *ctx);
typedef struct {
    char buf[512];
    size_t used;
    bool overflow;   // current line is too long, skip it
} lumen_linebuf_t;
void lumen_linebuf_init(lumen_linebuf_t *lb);
void lumen_linebuf_feed(lumen_linebuf_t *lb, const char *data, size_t len,
                        lumen_line_cb cb, void *ctx);
void lumen_linebuf_flush(lumen_linebuf_t *lb, lumen_line_cb cb, void *ctx);

// -------------------------------------------------------------------- DNS --
#define LUMEN_DNS_TYPE_A     1
#define LUMEN_DNS_TYPE_CNAME 5
#define LUMEN_DNS_TYPE_PTR   12
#define LUMEN_DNS_TYPE_TXT   16
#define LUMEN_DNS_TYPE_AAAA  28
#define LUMEN_DNS_TYPE_OPT   41
#define LUMEN_DNS_TYPE_SVCB  64
#define LUMEN_DNS_TYPE_HTTPS 65

#define LUMEN_RCODE_NOERROR  0
#define LUMEN_RCODE_SERVFAIL 2
#define LUMEN_RCODE_NXDOMAIN 3
#define LUMEN_RCODE_REFUSED  5

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    char name[LUMEN_MAX_NAME + 1];   // normalised
    size_t name_len;
    size_t question_end;             // offset just after the question section
} lumen_dns_query_t;

// Parses a client query. Returns false for anything we should not answer.
bool lumen_dns_parse_query(const uint8_t *pkt, size_t len, lumen_dns_query_t *q);

// Builds a "blocked" answer for the query in `pkt` into `out`:
// A -> 0.0.0.0, AAAA -> ::, anything else -> NOERROR with no answers.
// If `nxdomain` is true the answer is NXDOMAIN instead.
// Returns the response length, or 0 on error.
size_t lumen_dns_build_blocked(const uint8_t *pkt, const lumen_dns_query_t *q,
                               bool nxdomain, uint32_t ttl,
                               uint8_t *out, size_t out_size);

// Builds an answer with a single A record (used for lumen.local / lumen.lan).
size_t lumen_dns_build_a(const uint8_t *pkt, const lumen_dns_query_t *q,
                         const uint8_t ipv4[4], uint32_t ttl,
                         uint8_t *out, size_t out_size);

// Builds an answer with a single PTR record pointing at `target`
// (used so "nslookup" shows lumen.lan instead of "UnKnown").
size_t lumen_dns_build_ptr(const uint8_t *pkt, const lumen_dns_query_t *q,
                           const char *target, uint32_t ttl,
                           uint8_t *out, size_t out_size);

// "d.c.b.a.in-addr.arpa" for IPv4 a.b.c.d (bytes in network order).
size_t lumen_reverse_name(const uint8_t ipv4[4], char *out, size_t out_size);

// Builds a minimal error response (SERVFAIL, REFUSED...).
size_t lumen_dns_build_rcode(const uint8_t *pkt, const lumen_dns_query_t *q,
                             uint8_t rcode, uint8_t *out, size_t out_size);

// Rewrites the question name of query `pkt` to `new_name`, keeping id/flags,
// so it can be sent upstream (SafeSearch: www.google.com -> forcesafesearch...).
size_t lumen_dns_rewrite_question(const uint8_t *pkt, const lumen_dns_query_t *q,
                                  const char *new_name,
                                  uint8_t *out, size_t out_size);

// Given the upstream answer `up` for the rewritten target name, synthesises
// a response to the client's original question:
//   orig_name CNAME target ; then the A/AAAA/CNAME records of the upstream answer.
size_t lumen_dns_build_cname_answer(const lumen_dns_query_t *orig, const char *target,
                                    const uint8_t *up, size_t up_len,
                                    uint8_t *out, size_t out_size);

// Builds an answer with a single short TXT record.
size_t lumen_dns_build_txt(const uint8_t *pkt, const lumen_dns_query_t *q,
                           const char *text, uint32_t ttl,
                           uint8_t *out, size_t out_size);

// Largest UDP answer the client says it can take (EDNS), between 512 and 1232.
size_t lumen_dns_udp_limit(const uint8_t *pkt, size_t len, const lumen_dns_query_t *q);

// Data of EDNS option `code`, or NULL. Its length goes to `n`.
const uint8_t *lumen_dns_edns_option(const uint8_t *pkt, size_t len, const lumen_dns_query_t *q,
                                     uint16_t code, size_t *n);

// What the app on a paired computer says about itself: "0.1.7 LAPTOP-ANA".
// Only plain characters are kept. False when there is no usable version.
#define LUMEN_EDNS_APP  65001        // local use option code (RFC 6891)
#define LUMEN_APP_VER   16
#define LUMEN_APP_NAME  32
bool lumen_app_parse(const uint8_t *s, size_t len, char ver[LUMEN_APP_VER], char name[LUMEN_APP_NAME]);

// "0.1.9" (or "v0.1.9") as a number that sorts like versions do. "" gives 0.
uint32_t lumen_version_num(const char *s);

// The app marks each question with a counter: its clock, in ns since 1970. True
// when `ctr` is newer than `last`, which then moves on. `now` is our own clock (0 =
// not set): counters more than a day ahead of it are refused.
bool lumen_counter_fresh(uint64_t *last, uint64_t ctr, uint64_t now);

// Empty answer with the TC bit: tells the client to ask again over TCP.
size_t lumen_dns_build_truncated(const uint8_t *pkt, const lumen_dns_query_t *q,
                                 uint8_t *out, size_t out_size);

// True when an answer carries an address of a private network (or loopback,
// link-local, carrier NAT), also as a hint in an HTTPS record or inside IPv6. A public name must never point inside the house: that is how a
// web page reaches the panel or the router (DNS rebinding). 0.0.0.0 and :: are
// how filters say "blocked", so they pass. Unreadable answers count as private.
bool lumen_dns_points_private(const uint8_t *m, size_t len);

// Public names that point at home addresses by design (Plex).
bool lumen_private_allowed(const char *name, size_t len);

// --------------------------------------------------------------- web guard --
// Is `host` (the HTTP Host header) one of the panel's own names or `ip`?
bool lumen_host_ok(const char *host, const char *ip);

// True when JSON text never nests deeper than `max`. Checked before parsing:
// the parser is recursive and deep input would overflow the task stack.
bool lumen_json_shallow(const char *s, size_t len, int max);

// ------------------------------------------------------------------ policy --
// SafeSearch mapping. Returns the forced hostname for search/video sites
// (e.g. "www.google.com.br" -> "forcesafesearch.google.com") or NULL.
const char *lumen_safesearch_target(const char *name, size_t len);

// Domains that must always be answered NXDOMAIN to keep the filter effective:
// Firefox DoH canary, iCloud Private Relay, well-known public DoH resolvers.
bool lumen_is_bypass_domain(const char *name, size_t len);

typedef enum {
    LUMEN_VERDICT_FORWARD = 0,  // send upstream untouched
    LUMEN_VERDICT_BLOCK,        // answer 0.0.0.0 / ::
    LUMEN_VERDICT_NXDOMAIN,     // answer NXDOMAIN (bypass protection)
    LUMEN_VERDICT_SAFESEARCH,   // rewrite to SafeSearch host
    LUMEN_VERDICT_LOCAL,        // answer with the device's own address
} lumen_verdict_t;

typedef enum {
    LUMEN_REASON_NONE = 0,
    LUMEN_REASON_ALLOWLIST,
    LUMEN_REASON_DENYLIST,
    LUMEN_REASON_BLOCKLIST,
    LUMEN_REASON_BYPASS,
    LUMEN_REASON_SAFESEARCH,
    LUMEN_REASON_LOCAL,
} lumen_reason_t;

typedef struct {
    const lumen_set_t *blocklist;   // public lists (may be NULL)
    const lumen_set_t *allowlist;   // user allow: only overrides the user's own denylist
    const lumen_set_t *denylist;    // user deny
    bool safesearch;
    bool block_bypass;
} lumen_policy_t;

typedef struct {
    lumen_verdict_t verdict;
    lumen_reason_t reason;
    const char *safesearch_target;
} lumen_decision_t;

lumen_decision_t lumen_decide(const lumen_policy_t *p, const char *name, size_t len);

#ifdef __cplusplus
}
#endif
