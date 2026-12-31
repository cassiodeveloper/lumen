// SPDX-License-Identifier: GPL-3.0-or-later
// Host unit tests for lumen_core. Build: make -C test
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lumen_core.h"

static int fails = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { fails++; \
    printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

static void add(lumen_set_t *s, const char *d)
{
    lumen_set_push(s, lumen_hash64(d, strlen(d)));
}

static void test_normalize(void)
{
    char o[300];
    CHECK(lumen_normalize("  ExAmple.COM. ", 15, o, sizeof o) == 11 && !strcmp(o, "example.com"));
    CHECK(lumen_normalize("bad..name", 9, o, sizeof o) == 0);
    CHECK(lumen_normalize("sp ace.com", 10, o, sizeof o) == 0);
    CHECK(lumen_normalize("", 0, o, sizeof o) == 0);
}

static void test_parse_lines(void)
{
    char o[300];
    struct { const char *in, *out; } cases[] = {
        {"example.com", "example.com"},
        {"*.porn.example", "porn.example"},
        {"0.0.0.0 bad.site", "bad.site"},
        {"127.0.0.1\tBAD.site  # comment", "bad.site"},
        {"||ads.example.org^", "ads.example.org"},
        {"||ads.example.org^$third-party", NULL},
        {"# comment", NULL},
        {"! adblock comment", NULL},
        {"[Adblock Plus]", NULL},
        {"", NULL},
        {"0.0.0.0 0.0.0.0", NULL},
        {"127.0.0.1 localhost", NULL},
        {"::1 ip6-localhost", NULL},
        {"some words here", NULL},
        {"xxx\r", "xxx"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        size_t n = lumen_parse_list_line(cases[i].in, strlen(cases[i].in), o, sizeof o);
        if (cases[i].out) {
            CHECK(n && !strcmp(o, cases[i].out));
            if (!(n && !strcmp(o, cases[i].out))) printf("   case '%s' -> '%s'\n", cases[i].in, n ? o : "(none)");
        } else {
            CHECK(n == 0);
            if (n) printf("   case '%s' unexpectedly -> '%s'\n", cases[i].in, o);
        }
    }
}

static int line_count;
static void count_cb(const char *l, size_t n, void *ctx)
{
    (void)ctx;
    char o[300];
    if (lumen_parse_list_line(l, n, o, sizeof o)) line_count++;
}

static void test_linebuf(void)
{
    const char *body = "# hdr\na.com\r\nb.com\n0.0.0.0 c.com\nd.c";
    lumen_linebuf_t lb;
    lumen_linebuf_init(&lb);
    line_count = 0;
    // feed in awkward 3-byte chunks to exercise line joining
    for (size_t i = 0; i < strlen(body); i += 3) {
        size_t n = strlen(body) - i < 3 ? strlen(body) - i : 3;
        lumen_linebuf_feed(&lb, body + i, n, count_cb, NULL);
    }
    lumen_linebuf_flush(&lb, count_cb, NULL);
    CHECK(line_count == 4);

    // a line longer than the buffer is skipped, the next one still parses
    char big[2000];
    memset(big, 'a', sizeof big);
    lumen_linebuf_init(&lb);
    line_count = 0;
    lumen_linebuf_feed(&lb, big, sizeof big, count_cb, NULL);
    lumen_linebuf_feed(&lb, "\nok.com\n", 8, count_cb, NULL);
    CHECK(line_count == 1);
}

static void test_set(void)
{
    uint64_t buf[16];
    lumen_set_t s;
    lumen_set_init(&s, buf, 16);
    add(&s, "porn.example");
    add(&s, "xxx");
    add(&s, "porn.example");   // duplicate
    add(&s, "bad.co.uk");
    lumen_set_finalize(&s);
    CHECK(s.count == 3);
    size_t at = 99;
    CHECK(lumen_set_match_suffix(&s, "porn.example", 12, &at) && at == 0);
    CHECK(lumen_set_match_suffix(&s, "cdn.img.porn.example", 20, &at) && at == 8);
    CHECK(lumen_set_match_suffix(&s, "anything.xxx", 12, NULL));   // TLD block
    CHECK(!lumen_set_match_suffix(&s, "notporn.example", 15, NULL)); // label boundary
    CHECK(!lumen_set_match_suffix(&s, "example", 7, NULL));
    CHECK(!lumen_set_match_suffix(&s, "good.co.uk", 10, NULL));

    lumen_set_t tiny;
    uint64_t one[1];
    lumen_set_init(&tiny, one, 1);
    CHECK(lumen_set_push(&tiny, 1));
    CHECK(!lumen_set_push(&tiny, 2));
}

static void test_set_merge(void)
{
    uint64_t a[6] = {2, 4, 6}, b[] = {1, 4, 5, 9};
    lumen_set_t d = {a, 3, 5}, s = {b, 4, 4};
    CHECK(!lumen_set_merge(&d, &s) && d.count == 3 && a[0] == 2 && a[2] == 6);   // no room: untouched
    d.capacity = 6;
    CHECK(lumen_set_merge(&d, &s) && d.count == 6);
    uint64_t want[] = {1, 2, 4, 5, 6, 9};
    CHECK(memcmp(a, want, sizeof want) == 0);
    CHECK(lumen_set_merge(&d, &s) && d.count == 6 && memcmp(a, want, sizeof want) == 0);   // nothing new
    lumen_set_t none = {b, 0, 0};
    CHECK(lumen_set_merge(&d, &none) && d.count == 6);
    uint64_t e[4];
    lumen_set_t empty = {e, 0, 4};
    CHECK(lumen_set_merge(&empty, &s) && empty.count == 4 && memcmp(e, b, sizeof b) == 0);
}

static void test_set_large(void)
{
    const size_t N = 500000;
    uint64_t *buf = malloc(N * sizeof(uint64_t));
    lumen_set_t s;
    lumen_set_init(&s, buf, N);
    char d[64];
    for (size_t i = 0; i < N; i++) {
        int n = snprintf(d, sizeof d, "site%zu.example", i);
        lumen_set_push(&s, lumen_hash64(d, (size_t)n));
    }
    lumen_set_finalize(&s);
    CHECK(s.count == N);   // no 64-bit collisions expected
    int hits = 0, miss = 0;
    for (size_t i = 0; i < N; i += 997) {
        int n = snprintf(d, sizeof d, "www.site%zu.example", i);
        hits += lumen_set_match_suffix(&s, d, (size_t)n, NULL);
        n = snprintf(d, sizeof d, "other%zu.example", i);
        miss += lumen_set_match_suffix(&s, d, (size_t)n, NULL);
    }
    CHECK(hits == (int)((N + 996) / 997));
    CHECK(miss == 0);
    free(buf);
}

// Builds a DNS query packet for `name`/`qtype`.
static size_t mkquery(uint8_t *p, uint16_t id, const char *name, uint16_t qtype)
{
    memset(p, 0, 12);
    p[0] = id >> 8; p[1] = id & 0xFF;
    p[2] = 0x01;           // RD
    p[5] = 1;              // QDCOUNT
    size_t off = 12, start = 0, len = strlen(name);
    for (size_t i = 0; i <= len; i++) {
        if (i == len || name[i] == '.') {
            p[off++] = (uint8_t)(i - start);
            memcpy(p + off, name + start, i - start);
            off += i - start;
            start = i + 1;
        }
    }
    p[off++] = 0;
    p[off++] = qtype >> 8; p[off++] = qtype & 0xFF;
    p[off++] = 0; p[off++] = 1;
    return off;
}

static void test_dns(void)
{
    uint8_t pkt[512], out[512];
    lumen_dns_query_t q;
    size_t n = mkquery(pkt, 0xBEEF, "WWW.Porn.Example", LUMEN_DNS_TYPE_A);
    CHECK(lumen_dns_parse_query(pkt, n, &q));
    CHECK(q.id == 0xBEEF && !strcmp(q.name, "www.porn.example") && q.qtype == 1);
    CHECK(q.question_end == n);

    size_t r = lumen_dns_build_blocked(pkt, &q, false, 60, out, sizeof out);
    CHECK(r == n + 16);
    CHECK(out[0] == 0xBE && out[1] == 0xEF);
    CHECK((out[2] & 0x80) && (out[2] & 0x01));        // QR + RD
    CHECK((out[3] & 0x0F) == 0 && out[7] == 1);        // NOERROR, 1 answer
    CHECK(out[n + 2] == 0 && out[n + 3] == 1);         // type A
    CHECK(!memcmp(out + n + 12, "\0\0\0\0", 4));

    n = mkquery(pkt, 1, "x.example", LUMEN_DNS_TYPE_AAAA);
    lumen_dns_parse_query(pkt, n, &q);
    r = lumen_dns_build_blocked(pkt, &q, false, 60, out, sizeof out);
    CHECK(r == n + 12 + 16);

    r = lumen_dns_build_blocked(pkt, &q, true, 60, out, sizeof out);
    CHECK(r == n && (out[3] & 0x0F) == LUMEN_RCODE_NXDOMAIN && out[7] == 0);

    n = mkquery(pkt, 2, "x.example", LUMEN_DNS_TYPE_HTTPS);
    lumen_dns_parse_query(pkt, n, &q);
    r = lumen_dns_build_blocked(pkt, &q, false, 60, out, sizeof out);
    CHECK(r == n && out[7] == 0);

    // responses and truncated packets are rejected
    pkt[2] |= 0x80;
    CHECK(!lumen_dns_parse_query(pkt, n, &q));
    pkt[2] &= 0x7F;
    CHECK(!lumen_dns_parse_query(pkt, n - 3, &q));
    CHECK(!lumen_dns_parse_query(pkt, 5, &q));

    uint8_t ip[4] = {192, 168, 1, 50};
    char rev[40];
    CHECK(lumen_reverse_name(ip, rev, sizeof rev) && !strcmp(rev, "50.1.168.192.in-addr.arpa"));
    n = mkquery(pkt, 4, rev, LUMEN_DNS_TYPE_PTR);
    CHECK(lumen_dns_parse_query(pkt, n, &q) && q.qtype == LUMEN_DNS_TYPE_PTR);
    r = lumen_dns_build_ptr(pkt, &q, "lumen.lan", 300, out, sizeof out);
    CHECK(r == n + 12 + 11 && out[7] == 1 && !memcmp(out + n + 12, "\005lumen\003lan\000", 11));
    n = mkquery(pkt, 3, "lumen.local", LUMEN_DNS_TYPE_A);
    lumen_dns_parse_query(pkt, n, &q);
    r = lumen_dns_build_a(pkt, &q, ip, 30, out, sizeof out);
    CHECK(r == n + 16 && !memcmp(out + r - 4, ip, 4));
}

static void test_safesearch_rewrite(void)
{
    uint8_t pkt[512], fwd[512], out[1024];
    lumen_dns_query_t q;
    size_t n = mkquery(pkt, 0x1234, "www.google.com.br", LUMEN_DNS_TYPE_A);
    lumen_dns_parse_query(pkt, n, &q);
    const char *t = lumen_safesearch_target(q.name, q.name_len);
    CHECK(t && !strcmp(t, "forcesafesearch.google.com"));

    size_t f = lumen_dns_rewrite_question(pkt, &q, t, fwd, sizeof fwd);
    lumen_dns_query_t fq;
    CHECK(f && lumen_dns_parse_query(fwd, f, &fq) && !strcmp(fq.name, t) && fq.id == 0x1234);

    // fake upstream answer: question + 1 A record using a compression pointer
    uint8_t up[512];
    memcpy(up, fwd, f);
    up[2] |= 0x80; up[3] = 0x80; up[7] = 1;
    size_t o = f;
    up[o++] = 0xC0; up[o++] = 0x0C;
    up[o++] = 0; up[o++] = 1; up[o++] = 0; up[o++] = 1;
    up[o++] = 0; up[o++] = 0; up[o++] = 0x0E; up[o++] = 0x10;
    up[o++] = 0; up[o++] = 4;
    up[o++] = 216; up[o++] = 239; up[o++] = 38; up[o++] = 120;

    size_t r = lumen_dns_build_cname_answer(&q, t, up, o, out, sizeof out);
    CHECK(r > 0);
    CHECK(out[0] == 0x12 && out[1] == 0x34 && out[7] == 2);    // CNAME + A
    CHECK(!memcmp(out + r - 4, (uint8_t[]){216, 239, 38, 120}, 4));
    lumen_dns_query_t back;
    // the question section of the synthesized answer is the original name
    uint8_t tmp[1024];
    memcpy(tmp, out, r);
    tmp[2] &= 0x7F;
    CHECK(lumen_dns_parse_query(tmp, r, &back) && !strcmp(back.name, "www.google.com.br"));

    CHECK(lumen_safesearch_target("google.pl", 9));
    CHECK(lumen_safesearch_target("www.google.co.uk", 16));
    CHECK(!lumen_safesearch_target("mail.google.com", 15));
    CHECK(!lumen_safesearch_target("google.evil.example", 19));
    CHECK(!strcmp(lumen_safesearch_target("m.youtube.com", 13), "restrict.youtube.com"));
    CHECK(!strcmp(lumen_safesearch_target("www.bing.com", 12), "strict.bing.com"));
    CHECK(!strcmp(lumen_safesearch_target("duckduckgo.com", 14), "safe.duckduckgo.com"));
}

static void test_policy(void)
{
    uint64_t b1[8], b2[8], b3[8];
    lumen_set_t block, allow, deny;
    lumen_set_init(&block, b1, 8); lumen_set_init(&allow, b2, 8); lumen_set_init(&deny, b3, 8);
    add(&block, "porn.example");
    add(&block, "reddit.com");
    add(&block, "cleanbrowsing.org");
    add(&allow, "reddit.com");
    add(&deny, "tiktok.com");
    add(&deny, "school.example");
    add(&allow, "classroom.school.example");
    add(&allow, "bing.com");
    lumen_set_finalize(&block); lumen_set_finalize(&allow); lumen_set_finalize(&deny);
    lumen_policy_t p = {&block, &allow, &deny, true, true};

#define V(name) lumen_decide(&p, name, strlen(name))
    CHECK(V("a.porn.example").verdict == LUMEN_VERDICT_BLOCK);
    CHECK(V("a.porn.example").reason == LUMEN_REASON_BLOCKLIST);
    // zero tolerance: allowlisting never opens a public-list block
    CHECK(V("www.reddit.com").verdict == LUMEN_VERDICT_BLOCK);
    CHECK(V("www.reddit.com").reason == LUMEN_REASON_BLOCKLIST);
    // ...but it does carve exceptions out of the user's own denylist
    CHECK(V("classroom.school.example").verdict == LUMEN_VERDICT_FORWARD);
    CHECK(V("classroom.school.example").reason == LUMEN_REASON_ALLOWLIST);
    CHECK(V("games.school.example").reason == LUMEN_REASON_DENYLIST);
    // and allowlisting a search engine does not switch SafeSearch off
    CHECK(V("www.bing.com").verdict == LUMEN_VERDICT_SAFESEARCH);
    CHECK(V("v16.tiktok.com").reason == LUMEN_REASON_DENYLIST);
    CHECK(V("use-application-dns.net").verdict == LUMEN_VERDICT_NXDOMAIN);
    CHECK(V("mask.icloud.com").verdict == LUMEN_VERDICT_NXDOMAIN);
    CHECK(V("xyz.cloudflare-dns.com").verdict == LUMEN_VERDICT_NXDOMAIN);
    // the phone profile's resolver opens, its unfiltered-capable siblings do not
    CHECK(V("family-filter-dns.cleanbrowsing.org").verdict == LUMEN_VERDICT_FORWARD);
    CHECK(V("security-filter-dns.cleanbrowsing.org").verdict == LUMEN_VERDICT_BLOCK);
    CHECK(V("x.family-filter-dns.cleanbrowsing.org").verdict == LUMEN_VERDICT_BLOCK);
    CHECK(V("doh.cleanbrowsing.org").verdict == LUMEN_VERDICT_NXDOMAIN);
    CHECK(V("www.google.com").verdict == LUMEN_VERDICT_SAFESEARCH);
    CHECK(V("lumen.local").verdict == LUMEN_VERDICT_LOCAL);
    CHECK(V("wikipedia.org").verdict == LUMEN_VERDICT_FORWARD);
    p.safesearch = false;
    CHECK(V("www.google.com").verdict == LUMEN_VERDICT_FORWARD);
    p.block_bypass = false;
    CHECK(V("use-application-dns.net").verdict == LUMEN_VERDICT_FORWARD);
#undef V
}

// question + answers given as (type, rdlen, rdata)
static size_t ans(uint8_t *m, uint16_t type, uint16_t rdlen, const void *rdata)
{
    static const uint8_t head[] = {0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0, 1,'a',3,'c','o','m',0, 0,1,0,1,
                                   0xC0,12};
    memcpy(m, head, sizeof(head));
    size_t n = sizeof(head);
    m[n++] = (uint8_t)(type >> 8); m[n++] = (uint8_t)type; m[n++] = 0; m[n++] = 1;
    memset(m + n, 0, 4); n += 4;
    m[n++] = (uint8_t)(rdlen >> 8); m[n++] = (uint8_t)rdlen;
    memcpy(m + n, rdata, rdlen);
    return n + rdlen;
}

static void test_private(void)
{
    uint8_t m[128];
    struct { uint8_t a[4]; bool bad; } v4[] = {
        {{10,0,0,1},true}, {{127,0,0,1},true}, {{172,16,0,1},true}, {{172,31,9,9},true}, {{192,168,1,50},true},
        {{169,254,1,1},true}, {{0,0,0,1},true}, {{0,0,0,0},false}, {{172,32,0,1},false}, {{172,15,0,1},false},
        {{8,8,8,8},false}, {{192,169,0,1},false}, {{11,0,0,1},false},
        {{100,64,0,1},true}, {{100,127,255,254},true}, {{100,63,0,1},false}, {{100,128,0,1},false},   // carrier NAT
    };
    for (size_t i = 0; i < sizeof v4 / sizeof *v4; i++)
        CHECK(lumen_dns_points_private(m, ans(m, 1, 4, v4[i].a)) == v4[i].bad);
    struct { uint8_t a[16]; bool bad; } v6[] = {
        {{0},false}, {{[15]=1},true}, {{0xfe,0x80,[15]=1},true}, {{0xfd,0x12,[15]=1},true}, {{0xfc,[15]=1},true},
        {{[10]=0xff,0xff,192,168,1,1},true}, {{[10]=0xff,0xff,8,8,8,8},false}, {{0x26,0x06,0x47,[15]=1},false},
        {{0,0x64,0xff,0x9b,[12]=192,168,1,1},true}, {{0,0x64,0xff,0x9b,[12]=8,8,8,8},false},        // NAT64
        {{0,0x64,0xff,0x9b,0,1,[12]=8,8,8,8},true},                                                 // NAT64, local prefix
        {{0x20,0x02,10,0,0,1},true}, {{0x20,0x02,100,64,0,1},true}, {{0x20,0x02,8,8,8,8},false},    // 6to4
        {{[12]=192,168,1,1},true}, {{[12]=8,8,8,8},false},                                          // old IPv4-compatible form
    };
    for (size_t i = 0; i < sizeof v6 / sizeof *v6; i++)
        CHECK(lumen_dns_points_private(m, ans(m, 28, 16, v6[i].a)) == v6[i].bad);
    size_t n = ans(m, 1, 4, v4[10].a);
    for (size_t k = 0; k < n; k++) CHECK(lumen_dns_points_private(m, k));   // cut anywhere: refused
    CHECK(lumen_private_allowed("192-168-1-1.abc.plex.direct", 27));
    CHECK(!lumen_private_allowed("evilplex.direct", 15));
}

// Browsers connect straight to the addresses hinted in HTTPS (65) and SVCB (64)
// records: they count as much as A and AAAA.
static void test_private_hints(void)
{
    uint8_t m[128];
#define HINT(type, ...) ({ const uint8_t r_[] = {__VA_ARGS__}; lumen_dns_points_private(m, ans(m, type, sizeof r_, r_)); })
    CHECK(!HINT(65, 0,1,0, 0,1,0,3,2,'h','2'));                                        // no address at all
    CHECK(!HINT(65, 0,0,1,'a',3,'c','o','m',0));                                       // alias form
    CHECK(!HINT(65, 0,1,0, 0,1,0,3,2,'h','2', 0,4,0,4,8,8,8,8));
    CHECK(HINT(65, 0,1,0, 0,1,0,3,2,'h','2', 0,4,0,4,192,168,1,1));
    CHECK(HINT(64, 0,1,0, 0,4,0,4,10,0,0,1));
    CHECK(HINT(65, 0,1,0, 0,4,0,8,8,8,8,8,192,168,1,1));                               // second of the list
    CHECK(HINT(65, 0,1,1,'a',0, 0,6,0,16,0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1));
    CHECK(HINT(65, 0,1,0, 0,6,0,16,0,0x64,0xff,0x9b,0,0,0,0,0,0,0,0,192,168,1,1));
    CHECK(!HINT(65, 0,1,0, 0,6,0,16,0x26,0x06,0x47,0,0,0,0,0,0,0,0,0,0,0,0,1));
    CHECK(HINT(65, 0,1,0, 0,4,0,3,8,8,8));                                             // unreadable: refused
    CHECK(HINT(65, 0,1,0, 0,4,0,9,8,8,8,8));
    CHECK(HINT(65, 0,1,0, 0,4));
    CHECK(HINT(65, 0));
    CHECK(HINT(65, 0,1,9,'a',0));                                                      // name runs past the record
#undef HINT
}

// The app counts its questions with the clock (ns since 1970): a repeated or
// older packet must not make a computer look alive.
static void test_counter(void)
{
    const uint64_t h = 3600ULL * 1000000000, now = 1798600000ULL * 1000000000;
    uint64_t last = 0;
    CHECK(lumen_counter_fresh(&last, now, now) && last == now);
    CHECK(!lumen_counter_fresh(&last, now, now));                 // same packet again
    CHECK(!lumen_counter_fresh(&last, now - 1, now));             // older one
    CHECK(lumen_counter_fresh(&last, now + 1, now) && last == now + 1);
    CHECK(!lumen_counter_fresh(&last, now + 48 * h, now) && last == now + 1);   // days ahead: not a clock
    CHECK(lumen_counter_fresh(&last, now + 2 * h, now));          // a PC running a bit fast is fine
    last = 0;
    CHECK(lumen_counter_fresh(&last, now + 48 * h, 0));           // our own clock is not set yet
    CHECK(lumen_counter_fresh(&last, now + 5, now) && last == now + 5);         // once it is, a wrong mark heals
    CHECK(lumen_version_num("0.1.9") < lumen_version_num("0.1.10") && lumen_version_num("0.1.17") < lumen_version_num("1.0.0"));
    CHECK(lumen_version_num("v0.1.9") == lumen_version_num("0.1.9") && lumen_version_num("") < lumen_version_num("0.1.9"));
}

static void test_answers(void)
{
    uint8_t q[128] = {0x12,0x34,1,0,0,1,0,0,0,0,0,1, 1,'a',3,'c','o','m',0, 0,16,0,1,  0,0,41,0x04,0xD0,0,0,0,0,0,0}, o[256];
    lumen_dns_query_t p;
    CHECK(lumen_dns_parse_query(q, 34, &p));
    CHECK(lumen_dns_udp_limit(q, 34, &p) == 1232);
    q[26] = 0xFF; CHECK(lumen_dns_udp_limit(q, 34, &p) == 1232);
    q[26] = 0; CHECK(lumen_dns_udp_limit(q, 34, &p) == 512);
    CHECK(lumen_dns_udp_limit(q, 25, &p) == 512);
    // the app's version and name travel in an EDNS option, after others
    uint8_t e[64]; size_t en;
    memcpy(e, q, 34);
    const uint8_t opts[] = {0,10,0,2,9,9, 0xFD,0xE9,0,9,'0','.','1','.','7',' ','P','C','1'};
    memcpy(e + 34, opts, sizeof opts); e[33] = sizeof opts;
    const uint8_t *od = lumen_dns_edns_option(e, 34 + sizeof opts, &p, LUMEN_EDNS_APP, &en);
    CHECK(od && en == 9 && !memcmp(od, "0.1.7 PC1", 9));
    CHECK(!lumen_dns_edns_option(e, 34 + sizeof opts, &p, 77, &en));
    CHECK(!lumen_dns_edns_option(q, 34, &p, LUMEN_EDNS_APP, &en));
    for (size_t k = 23; k < 34 + sizeof opts; k++) CHECK(!lumen_dns_edns_option(e, k, &p, LUMEN_EDNS_APP, &en));
    e[43] = 200; CHECK(!lumen_dns_edns_option(e, 34 + sizeof opts, &p, LUMEN_EDNS_APP, &en));   // option longer than the packet
    char ver[LUMEN_APP_VER], nm[LUMEN_APP_NAME];
#define APP(s) lumen_app_parse((const uint8_t *)s, strlen(s), ver, nm)
    CHECK(APP("0.1.7 LAPTOP-ANA") && !strcmp(ver, "0.1.7") && !strcmp(nm, "LAPTOP-ANA"));
    CHECK(APP("0.1.7") && !nm[0]);
    CHECK(APP("1.0 <img src=x>\"\n\xff") && !strcmp(nm, "imgsrcx"));
    CHECK(APP("1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") && strlen(nm) == LUMEN_APP_NAME - 1);
    CHECK(!APP("") && !APP(" PC") && !APP("beta PC") && !APP("1111111111111111 PC"));
    size_t n = lumen_dns_build_txt(q, &p, "catholic=1", 0, o, sizeof o);
    CHECK(n > 11 && o[7] == 1 && o[n - 11] == 10 && !memcmp(o + n - 10, "catholic=1", 10));
    CHECK(lumen_dns_build_txt(q, &p, "catholic=1", 0, o, n - 1) == 0);
    n = lumen_dns_build_truncated(q, &p, o, sizeof o);
    CHECK(n >= 12 && (o[2] & 0x82) == 0x82 && o[7] == 0);
}

static void test_web_guard(void)
{
    const char *ip = "192.168.1.50";
    const char *good[] = {"lumen.local", "LUMEN.local:80", "lumen.lan", "lumen", "192.168.1.50", "192.168.1.50:80",
                          "lumen-2.local", "lumen.local."};
    const char *bad[] = {"", "evil.com", "lumen.local.evil.com", "192.168.1.501", "192.168.1.5", "lumen.local:8080",
                         "lumen-.local", "lumen-x.local", "lumen-2.local.evil.com", "xlumen.local", ":80", "0.0.0.0",
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) CHECK(lumen_host_ok(good[i], ip));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(!lumen_host_ok(bad[i], ip));
#define J(s, d) lumen_json_shallow(s, strlen(s), d)
    CHECK(J("{\"a\":[1,{\"b\":2}]}", 3));
    CHECK(!J("{\"a\":[1,{\"b\":2}]}", 2));
    CHECK(J("{\"a\":\"[[[[[[\\\"[[[[\"}", 2));
    CHECK(!J("[[[[[[[", 6));
#undef J
}

int main(void)
{
    test_private();
    test_private_hints();
    test_counter();
    test_answers();
    test_web_guard();
    test_normalize();
    test_parse_lines();
    test_linebuf();
    test_set();
    test_set_merge();
    test_set_large();
    test_dns();
    test_safesearch_rewrite();
    test_policy();
    printf("%d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
