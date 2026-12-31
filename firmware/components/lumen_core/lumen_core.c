// SPDX-License-Identifier: GPL-3.0-or-later
#include "lumen_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ================================================================ hashing ==

uint64_t lumen_hash64(const char *s, size_t len)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 0x100000001b3ULL;
    }
    // final avalanche (splitmix64 finaliser) so similar names spread well
    h ^= h >> 30; h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27; h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

static int is_name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

size_t lumen_normalize(const char *in, size_t len, char *out, size_t out_size)
{
    while (len && (*in == ' ' || *in == '\t')) { in++; len--; }
    while (len && (in[len - 1] == ' ' || in[len - 1] == '\t' || in[len - 1] == '\r' ||
                   in[len - 1] == '\n')) len--;
    if (len && in[len - 1] == '.') len--;
    if (len == 0 || len > LUMEN_MAX_NAME || len + 1 > out_size) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (!is_name_char(c)) return 0;
        if (c == '.' && (i == 0 || out[i - 1] == '.')) return 0;  // empty label
        out[i] = c;
    }
    out[len] = '\0';
    return len;
}

// ============================================================== hash sets ==

void lumen_set_init(lumen_set_t *s, uint64_t *buf, size_t capacity)
{
    s->items = buf;
    s->count = 0;
    s->capacity = capacity;
}

bool lumen_set_push(lumen_set_t *s, uint64_t h)
{
    if (s->count >= s->capacity) return false;
    s->items[s->count++] = h;
    return true;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

void lumen_set_finalize(lumen_set_t *s)
{
    if (s->count < 2) return;
    qsort(s->items, s->count, sizeof(uint64_t), cmp_u64);
    size_t w = 1;
    for (size_t r = 1; r < s->count; r++) {
        if (s->items[r] != s->items[w - 1]) s->items[w++] = s->items[r];
    }
    s->count = w;
}

bool lumen_set_merge(lumen_set_t *dst, const lumen_set_t *src)
{
    size_t missing = 0;
    for (size_t i = 0, j = 0; j < src->count; j++) {
        while (i < dst->count && dst->items[i] < src->items[j]) i++;
        if (i == dst->count || dst->items[i] != src->items[j]) missing++;
    }
    if (missing > dst->capacity - dst->count) return false;
    // from the end, so nothing is overwritten before it is read
    size_t i = dst->count, j = src->count, w = i + missing;
    dst->count = w;
    while (j) {
        if (i && dst->items[i - 1] >= src->items[j - 1]) {
            if (dst->items[i - 1] == src->items[j - 1]) j--;
            dst->items[--w] = dst->items[--i];
        } else {
            dst->items[--w] = src->items[--j];
        }
    }
    return true;
}

bool lumen_set_contains(const lumen_set_t *s, uint64_t h)
{
    if (!s || s->count == 0) return false;
    size_t lo = 0, hi = s->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t v = s->items[mid];
        if (v == h) return true;
        if (v < h) lo = mid + 1; else hi = mid;
    }
    return false;
}

bool lumen_set_match_suffix(const lumen_set_t *s, const char *name, size_t len,
                            size_t *matched)
{
    if (!s || s->count == 0 || len == 0) return false;
    size_t off = 0;
    for (;;) {
        if (lumen_set_contains(s, lumen_hash64(name + off, len - off))) {
            if (matched) *matched = off;
            return true;
        }
        const char *dot = memchr(name + off, '.', len - off);
        if (!dot) return false;
        off = (size_t)(dot - name) + 1;
        if (off >= len) return false;
    }
}

// ========================================================== list parsing ==

static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

size_t lumen_parse_list_line(const char *line, size_t len, char *out, size_t out_size)
{
    size_t i = 0;
    while (i < len && is_space(line[i])) i++;
    if (i >= len || line[i] == '#' || line[i] == '!' || line[i] == '[') return 0;

    const char *p = line + i;
    size_t n = len - i;

    // strip inline comment
    for (size_t k = 0; k < n; k++) {
        if (p[k] == '#') { n = k; break; }
    }

    while (n && is_space(p[n - 1])) n--;

    // hosts format: "<ip> <domain>"
    size_t first_end = 0;
    while (first_end < n && !is_space(p[first_end])) first_end++;
    if (first_end < n) {
        // more than one token: take the second if the first looks like an IP
        int looks_ip = 1;
        for (size_t k = 0; k < first_end; k++) {
            char c = p[k];
            if (!((c >= '0' && c <= '9') || c == '.' || c == ':' || (c >= 'a' && c <= 'f'))) {
                looks_ip = 0;
                break;
            }
        }
        if (!looks_ip) return 0;
        size_t s2 = first_end;
        while (s2 < n && is_space(p[s2])) s2++;
        size_t e2 = s2;
        while (e2 < n && !is_space(p[e2])) e2++;
        p += s2;
        n = e2 - s2;
    } else {
        n = first_end;
    }

    // adblock style ||domain^ (ignore rules with options or paths)
    if (n >= 2 && p[0] == '|' && p[1] == '|') {
        p += 2; n -= 2;
        if (n && p[n - 1] == '^') n--;
        else return 0;
    }
    // wildcard *.domain
    if (n >= 2 && p[0] == '*' && p[1] == '.') { p += 2; n -= 2; }

    size_t r = lumen_normalize(p, n, out, out_size);
    if (r == 0) return 0;
    // skip hosts-file boilerplate
    if (!strcmp(out, "localhost") || !strcmp(out, "localhost.localdomain") ||
        !strcmp(out, "local") || !strcmp(out, "broadcasthost") ||
        !strcmp(out, "0.0.0.0") || !strcmp(out, "ip6-localhost") ||
        !strcmp(out, "ip6-loopback")) return 0;
    // must contain at least one letter (rejects bare IPs)
    int has_alpha = 0;
    for (size_t k = 0; k < r; k++) if (out[k] >= 'a' && out[k] <= 'z') { has_alpha = 1; break; }
    return has_alpha ? r : 0;
}

void lumen_linebuf_init(lumen_linebuf_t *lb)
{
    lb->used = 0;
    lb->overflow = false;
}

void lumen_linebuf_feed(lumen_linebuf_t *lb, const char *data, size_t len,
                        lumen_line_cb cb, void *ctx)
{
    for (size_t i = 0; i < len; i++) {
        char c = data[i];
        if (c == '\n') {
            if (!lb->overflow) cb(lb->buf, lb->used, ctx);
            lb->used = 0;
            lb->overflow = false;
        } else if (!lb->overflow) {
            if (lb->used < sizeof(lb->buf)) lb->buf[lb->used++] = c;
            else lb->overflow = true;
        }
    }
}

void lumen_linebuf_flush(lumen_linebuf_t *lb, lumen_line_cb cb, void *ctx)
{
    if (lb->used && !lb->overflow) cb(lb->buf, lb->used, ctx);
    lb->used = 0;
    lb->overflow = false;
}

// =================================================================== DNS ==

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

bool lumen_dns_parse_query(const uint8_t *pkt, size_t len, lumen_dns_query_t *q)
{
    if (len < 12 + 5) return false;
    uint16_t flags = rd16(pkt + 2);
    if (flags & 0x8000) return false;              // QR set: not a query
    if (((flags >> 11) & 0xF) != 0) return false;  // only standard queries
    if (rd16(pkt + 4) != 1) return false;          // exactly one question

    q->id = rd16(pkt);
    q->flags = flags;
    size_t off = 12, n = 0;
    for (;;) {
        if (off >= len) return false;
        uint8_t l = pkt[off++];
        if (l == 0) break;
        if (l & 0xC0) return false;                // no compression in questions
        if (off + l > len || n + l + 1 > LUMEN_MAX_NAME) return false;
        if (n) q->name[n++] = '.';
        for (uint8_t k = 0; k < l; k++) {
            char c = (char)pkt[off + k];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            q->name[n++] = c;
        }
        off += l;
    }
    if (off + 4 > len) return false;
    q->name[n] = '\0';
    q->name_len = n;
    q->qtype = rd16(pkt + off);
    q->qclass = rd16(pkt + off + 2);
    q->question_end = off + 4;
    return true;
}

// Writes header + original question. Returns offset after the question.
static size_t write_head(const uint8_t *pkt, const lumen_dns_query_t *q, uint8_t rcode,
                         uint16_t ancount, uint8_t *out, size_t out_size)
{
    if (q->question_end > out_size) return 0;
    memcpy(out, pkt, q->question_end);
    uint16_t flags = (uint16_t)(0x8000 | (q->flags & 0x0100) | 0x0080 | (rcode & 0xF));
    wr16(out + 2, flags);
    wr16(out + 4, 1);
    wr16(out + 6, ancount);
    wr16(out + 8, 0);
    wr16(out + 10, 0);
    return q->question_end;
}

static size_t put_rr_ptr(uint8_t *out, size_t off, size_t out_size, uint16_t type,
                         uint32_t ttl, const uint8_t *rdata, uint16_t rdlen)
{
    if (off + 12 + rdlen > out_size) return 0;
    wr16(out + off, 0xC00C);           // pointer to the question name
    wr16(out + off + 2, type);
    wr16(out + off + 4, 1);            // IN
    wr32(out + off + 6, ttl);
    wr16(out + off + 10, rdlen);
    memcpy(out + off + 12, rdata, rdlen);
    return off + 12 + rdlen;
}

size_t lumen_dns_build_blocked(const uint8_t *pkt, const lumen_dns_query_t *q,
                               bool nxdomain, uint32_t ttl,
                               uint8_t *out, size_t out_size)
{
    static const uint8_t zero16[16] = {0};
    if (nxdomain) return write_head(pkt, q, LUMEN_RCODE_NXDOMAIN, 0, out, out_size);
    bool a = q->qtype == LUMEN_DNS_TYPE_A, aaaa = q->qtype == LUMEN_DNS_TYPE_AAAA;
    size_t off = write_head(pkt, q, LUMEN_RCODE_NOERROR, (a || aaaa) ? 1 : 0, out, out_size);
    if (!off) return 0;
    if (a) return put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_A, ttl, zero16, 4);
    if (aaaa) return put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_AAAA, ttl, zero16, 16);
    return off;
}

size_t lumen_dns_build_a(const uint8_t *pkt, const lumen_dns_query_t *q,
                         const uint8_t ipv4[4], uint32_t ttl,
                         uint8_t *out, size_t out_size)
{
    bool a = q->qtype == LUMEN_DNS_TYPE_A;
    size_t off = write_head(pkt, q, LUMEN_RCODE_NOERROR, a ? 1 : 0, out, out_size);
    if (!off || !a) return off;
    return put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_A, ttl, ipv4, 4);
}

size_t lumen_dns_build_rcode(const uint8_t *pkt, const lumen_dns_query_t *q,
                             uint8_t rcode, uint8_t *out, size_t out_size)
{
    return write_head(pkt, q, rcode, 0, out, out_size);
}

// Encodes "a.b.c" as DNS labels. Returns bytes written or 0.
static size_t encode_name(const char *name, uint8_t *out, size_t out_size)
{
    size_t len = strlen(name), off = 0, start = 0;
    if (len + 2 > out_size || len > LUMEN_MAX_NAME) return 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || name[i] == '.') {
            size_t l = i - start;
            if (l == 0 || l > 63) return 0;
            out[off++] = (uint8_t)l;
            memcpy(out + off, name + start, l);
            off += l;
            start = i + 1;
        }
    }
    out[off++] = 0;
    return off;
}

size_t lumen_dns_build_ptr(const uint8_t *pkt, const lumen_dns_query_t *q,
                           const char *target, uint32_t ttl,
                           uint8_t *out, size_t out_size)
{
    uint8_t rdata[LUMEN_MAX_NAME + 2];
    size_t rn = encode_name(target, rdata, sizeof(rdata));
    if (!rn) return 0;
    size_t off = write_head(pkt, q, LUMEN_RCODE_NOERROR, 1, out, out_size);
    if (!off) return 0;
    return put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_PTR, ttl, rdata, (uint16_t)rn);
}

size_t lumen_reverse_name(const uint8_t ip[4], char *out, size_t out_size)
{
    int n = snprintf(out, out_size, "%u.%u.%u.%u.in-addr.arpa", ip[3], ip[2], ip[1], ip[0]);
    return (n > 0 && (size_t)n < out_size) ? (size_t)n : 0;
}

size_t lumen_dns_rewrite_question(const uint8_t *pkt, const lumen_dns_query_t *q,
                                  const char *new_name,
                                  uint8_t *out, size_t out_size)
{
    if (out_size < 12) return 0;
    memcpy(out, pkt, 12);
    wr16(out + 6, 0); wr16(out + 8, 0); wr16(out + 10, 0);
    size_t n = encode_name(new_name, out + 12, out_size - 12);
    if (!n || 12 + n + 4 > out_size) return 0;
    size_t off = 12 + n;
    wr16(out + off, q->qtype);
    wr16(out + off + 2, q->qclass);
    return off + 4;
}

// Reads a possibly compressed name at `*off` into dotted form.
static bool read_name(const uint8_t *m, size_t len, size_t *off, char *out, size_t out_size)
{
    size_t p = *off, n = 0;
    int jumps = 0;
    bool jumped = false;
    for (;;) {
        if (p >= len) return false;
        uint8_t l = m[p];
        if ((l & 0xC0) == 0xC0) {
            if (p + 1 >= len || ++jumps > 16) return false;
            size_t target = ((size_t)(l & 0x3F) << 8) | m[p + 1];
            if (!jumped) *off = p + 2;
            jumped = true;
            p = target;
            continue;
        }
        if (l & 0xC0) return false;
        p++;
        if (l == 0) break;
        if (p + l > len || n + l + 2 > out_size) return false;
        if (n) out[n++] = '.';
        for (uint8_t k = 0; k < l; k++) {
            char c = (char)m[p + k];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            out[n++] = c;
        }
        p += l;
    }
    out[n] = '\0';
    if (!jumped) *off = p;
    return true;
}

size_t lumen_dns_build_cname_answer(const lumen_dns_query_t *orig, const char *target,
                                    const uint8_t *up, size_t up_len,
                                    uint8_t *out, size_t out_size)
{
    if (up_len < 12 || out_size < 12) return 0;
    uint16_t up_flags = rd16(up + 2);
    uint16_t qd = rd16(up + 4), an = rd16(up + 6);

    // header
    wr16(out, orig->id);
    wr16(out + 2, (uint16_t)(0x8000 | (orig->flags & 0x0100) | 0x0080 | (up_flags & 0xF)));
    wr16(out + 4, 1);
    wr16(out + 8, 0);
    wr16(out + 10, 0);
    size_t off = 12;

    // question (original name)
    size_t n = encode_name(orig->name, out + off, out_size - off);
    if (!n || off + n + 4 > out_size) return 0;
    off += n;
    wr16(out + off, orig->qtype);
    wr16(out + off + 2, orig->qclass);
    off += 4;

    // orig CNAME target
    uint8_t tname[LUMEN_MAX_NAME + 2];
    size_t tn = encode_name(target, tname, sizeof(tname));
    if (!tn) return 0;
    off = put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_CNAME, 300, tname, (uint16_t)tn);
    if (!off) return 0;
    uint16_t count = 1;

    // skip upstream questions
    size_t p = 12;
    char nm[LUMEN_MAX_NAME + 2];
    for (uint16_t i = 0; i < qd; i++) {
        if (!read_name(up, up_len, &p, nm, sizeof(nm)) || p + 4 > up_len) return 0;
        p += 4;
    }
    // copy answers, decompressing names
    for (uint16_t i = 0; i < an; i++) {
        if (!read_name(up, up_len, &p, nm, sizeof(nm)) || p + 10 > up_len) break;
        uint16_t type = rd16(up + p), klass = rd16(up + p + 2);
        uint32_t ttl = ((uint32_t)rd16(up + p + 4) << 16) | rd16(up + p + 6);
        uint16_t rdlen = rd16(up + p + 8);
        size_t rd = p + 10;
        if (rd + rdlen > up_len) break;
        p = rd + rdlen;

        uint8_t rdata[LUMEN_MAX_NAME + 2];
        size_t rlen;
        if (type == LUMEN_DNS_TYPE_A || type == LUMEN_DNS_TYPE_AAAA) {
            if (rdlen > sizeof(rdata)) continue;
            memcpy(rdata, up + rd, rdlen);
            rlen = rdlen;
        } else if (type == LUMEN_DNS_TYPE_CNAME) {
            size_t rp = rd;
            char cn[LUMEN_MAX_NAME + 2];
            if (!read_name(up, up_len, &rp, cn, sizeof(cn))) continue;
            rlen = encode_name(cn, rdata, sizeof(rdata));
            if (!rlen) continue;
        } else {
            continue;
        }
        size_t on = encode_name(nm, out + off, out_size - off);
        if (!on || off + on + 10 + rlen > out_size) break;
        off += on;
        wr16(out + off, type);
        wr16(out + off + 2, klass);
        wr32(out + off + 4, ttl);
        wr16(out + off + 8, (uint16_t)rlen);
        memcpy(out + off + 10, rdata, rlen);
        off += 10 + rlen;
        count++;
    }
    wr16(out + 6, count);
    return off;
}

size_t lumen_dns_build_txt(const uint8_t *pkt, const lumen_dns_query_t *q,
                           const char *text, uint32_t ttl,
                           uint8_t *out, size_t out_size)
{
    uint8_t rdata[256];
    size_t n = strlen(text);
    if (n > 255) return 0;
    rdata[0] = (uint8_t)n;
    memcpy(rdata + 1, text, n);
    size_t off = write_head(pkt, q, LUMEN_RCODE_NOERROR, 1, out, out_size);
    if (!off) return 0;
    return put_rr_ptr(out, off, out_size, LUMEN_DNS_TYPE_TXT, ttl, rdata, (uint16_t)(n + 1));
}

// Moves `*off` past the name, returns false when it does not fit.
static bool skip_name(const uint8_t *m, size_t len, size_t *off)
{
    size_t p = *off;
    while (p < len) {
        uint8_t l = m[p];
        if ((l & 0xC0) == 0xC0) { *off = p + 2; return p + 2 <= len; }
        if (l & 0xC0) return false;
        p += 1 + (size_t)l;
        if (l == 0) { *off = p; return p <= len; }
    }
    return false;
}

size_t lumen_dns_udp_limit(const uint8_t *pkt, size_t len, const lumen_dns_query_t *q)
{
    size_t p = q->question_end;
    uint32_t rrs = (uint32_t)rd16(pkt + 6) + rd16(pkt + 8) + rd16(pkt + 10);
    for (; rrs; rrs--) {
        if (!skip_name(pkt, len, &p) || p + 10 > len) break;
        uint16_t type = rd16(pkt + p), size = rd16(pkt + p + 2);
        if (type == LUMEN_DNS_TYPE_OPT) return size < 512 ? 512 : size > 1232 ? 1232 : size;
        p += 10 + (size_t)rd16(pkt + p + 8);
    }
    return 512;
}

const uint8_t *lumen_dns_edns_option(const uint8_t *pkt, size_t len, const lumen_dns_query_t *q,
                                     uint16_t code, size_t *n)
{
    size_t p = q->question_end;
    uint32_t rrs = (uint32_t)rd16(pkt + 6) + rd16(pkt + 8) + rd16(pkt + 10);
    for (; rrs; rrs--) {
        if (!skip_name(pkt, len, &p) || p + 10 > len) return NULL;
        uint16_t type = rd16(pkt + p);
        size_t end = p + 10 + rd16(pkt + p + 8);
        p += 10;
        if (end > len) return NULL;
        if (type == LUMEN_DNS_TYPE_OPT) {
            while (p + 4 <= end) {
                size_t size = rd16(pkt + p + 2);
                if (p + 4 + size > end) return NULL;
                if (rd16(pkt + p) == code) { *n = size; return pkt + p + 4; }
                p += 4 + size;
            }
            return NULL;
        }
        p = end;
    }
    return NULL;
}

bool lumen_app_parse(const uint8_t *s, size_t len, char ver[LUMEN_APP_VER], char name[LUMEN_APP_NAME])
{
    size_t i = 0, v = 0, n = 0;
    for (; i < len && s[i] != ' '; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || s[i] == '.') || v == LUMEN_APP_VER - 1) return false;
        ver[v++] = (char)s[i];
    }
    ver[v] = '\0';
    for (i++; i < len && n < LUMEN_APP_NAME - 1; i++) {
        uint8_t c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
            name[n++] = (char)c;
    }
    name[n] = '\0';
    return v > 0;
}

uint32_t lumen_version_num(const char *s)
{
    if (*s == 'v' || *s == 'V') s++;
    uint32_t v = 0;
    for (int part = 0; part < 3; part++) {
        uint32_t n = 0;
        for (; *s >= '0' && *s <= '9'; s++) if (n < 1000) n = n * 10 + (uint32_t)(*s - '0');
        v = v * 1000 + (n < 1000 ? n : 999);
        if (*s == '.') s++;
    }
    return v;
}

bool lumen_counter_fresh(uint64_t *last, uint64_t ctr, uint64_t now)
{
    const uint64_t day = 86400ULL * 1000000000;
    if (now && *last > now + day) *last = 0;   // taken before our clock was set
    if (ctr <= *last || (now && ctr > now + day)) return false;
    *last = ctr;
    return true;
}

size_t lumen_dns_build_truncated(const uint8_t *pkt, const lumen_dns_query_t *q,
                                 uint8_t *out, size_t out_size)
{
    size_t n = write_head(pkt, q, LUMEN_RCODE_NOERROR, 0, out, out_size);
    if (n) out[2] |= 0x02;
    return n;
}

static bool private4(const uint8_t *a)
{
    static const uint8_t zero[4] = {0};
    if (memcmp(a, zero, 4) == 0) return false;
    return a[0] == 0 || a[0] == 10 || (a[0] == 100 && (a[1] & 0xC0) == 64) || a[0] == 127 || (a[0] == 172 && (a[1] & 0xF0) == 16) ||
           (a[0] == 192 && a[1] == 168) || (a[0] == 169 && a[1] == 254);
}

static bool private6(const uint8_t *a)
{
    static const uint8_t zero[16] = {0};
    if (memcmp(a, zero, 16) == 0) return false;
    if (memcmp(a, zero, 15) == 0 && a[15] == 1) return true;           // ::1
    // forms that carry an IPv4 address: ::ffff:a.b.c.d, ::a.b.c.d, NAT64 and 6to4
    static const uint8_t nat64[12] = {0, 0x64, 0xFF, 0x9B};
    if (memcmp(a, zero, 10) == 0 && a[10] == 0xFF && a[11] == 0xFF) return private4(a + 12);
    if (memcmp(a, zero, 12) == 0 || memcmp(a, nat64, 12) == 0) return private4(a + 12);
    if (memcmp(a, nat64, 4) == 0 && a[4] == 0 && a[5] == 1) return true;   // 64:ff9b:1::/48, local by definition
    if (a[0] == 0x20 && a[1] == 0x02) return private4(a + 2);
    return (a[0] & 0xFE) == 0xFC || (a[0] == 0xFE && (a[1] & 0xC0) == 0x80);
}

// SVCB/HTTPS data (RFC 9460): priority, target name, then key/length/value.
static bool hints_private(const uint8_t *r, size_t len)
{
    size_t p = 2;
    if (!skip_name(r, len, &p)) return true;
    while (p < len) {
        if (p + 4 > len) return true;
        uint16_t key = rd16(r + p), n = rd16(r + p + 2);
        p += 4;
        if (p + n > len) return true;
        size_t step = key == 4 ? 4 : key == 6 ? 16 : 0;   // ipv4hint, ipv6hint
        if (step && n % step) return true;
        for (size_t i = 0; step && i < n; i += step)
            if (step == 4 ? private4(r + p + i) : private6(r + p + i)) return true;
        p += n;
    }
    return false;
}

bool lumen_dns_points_private(const uint8_t *m, size_t len)
{
    if (len < 12) return true;
    size_t p = 12;
    for (uint16_t i = rd16(m + 4); i; i--) {
        if (!skip_name(m, len, &p) || p + 4 > len) return true;
        p += 4;
    }
    for (uint16_t i = rd16(m + 6); i; i--) {
        if (!skip_name(m, len, &p) || p + 10 > len) return true;
        uint16_t type = rd16(m + p), rdlen = rd16(m + p + 8);
        p += 10;
        if (p + rdlen > len) return true;
        if (type == LUMEN_DNS_TYPE_A && (rdlen != 4 || private4(m + p))) return true;
        if (type == LUMEN_DNS_TYPE_AAAA && (rdlen != 16 || private6(m + p))) return true;
        if ((type == LUMEN_DNS_TYPE_SVCB || type == LUMEN_DNS_TYPE_HTTPS) && hints_private(m + p, rdlen)) return true;
        p += rdlen;
    }
    return false;
}

// ============================================================= web guard ==

bool lumen_host_ok(const char *host, const char *ip)
{
    char h[32];
    size_t n = 0;
    for (; host[n] && host[n] != ':'; n++) {
        if (n + 1 >= sizeof(h)) return false;
        char c = host[n];
        h[n] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
    }
    h[n] = '\0';
    if (host[n] == ':' && strcmp(host + n, ":80") != 0) return false;
    if (n && h[n - 1] == '.') h[--n] = '\0';
    if (!strcmp(h, "lumen") || !strcmp(h, "lumen.lan") || !strcmp(h, "lumen.local")) return true;
    if (ip && ip[0] && !strcmp(h, ip)) return true;
    // a second LUMEN on the same network is renamed lumen-2.local by mDNS
    if (n > 12 && !strncmp(h, "lumen-", 6) && !strcmp(h + n - 6, ".local")) {
        for (size_t i = 6; i < n - 6; i++) if (h[i] < '0' || h[i] > '9') return false;
        return true;
    }
    return false;
}

bool lumen_json_shallow(const char *s, size_t len, int max)
{
    int depth = 0;
    bool str = false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (str) {
            if (c == '\\') i++;
            else if (c == '"') str = false;
        } else if (c == '"') str = true;
        else if (c == '[' || c == '{') { if (++depth > max) return false; }
        else if (c == ']' || c == '}') depth--;
    }
    return true;
}

// ================================================================ policy ==

static bool ends_with_label(const char *name, size_t len, const char *suffix)
{
    size_t sl = strlen(suffix);
    if (len < sl) return false;
    if (memcmp(name + len - sl, suffix, sl) != 0) return false;
    return len == sl || name[len - sl - 1] == '.';
}

static bool eq(const char *name, size_t len, const char *s)
{
    return strlen(s) == len && memcmp(name, s, len) == 0;
}

// google.<tld>, google.co.<cc>, google.com.<cc> (optionally with www.)
static bool is_google_search(const char *name, size_t len)
{
    if (len > 4 && memcmp(name, "www.", 4) == 0) { name += 4; len -= 4; }
    if (len < 9 || memcmp(name, "google.", 7) != 0) return false;
    const char *rest = name + 7;
    size_t rl = len - 7, labels = 1, cur = 0;
    for (size_t i = 0; i < rl; i++) {
        if (rest[i] == '.') {
            if (cur == 0 || cur > 3) return false;
            labels++; cur = 0;
        } else {
            if (!(rest[i] >= 'a' && rest[i] <= 'z')) return false;
            cur++;
        }
    }
    return cur >= 2 && cur <= 3 && labels <= 2;
}

const char *lumen_safesearch_target(const char *name, size_t len)
{
    if (is_google_search(name, len)) return "forcesafesearch.google.com";
    if (eq(name, len, "www.youtube.com") || eq(name, len, "youtube.com") ||
        eq(name, len, "m.youtube.com") || eq(name, len, "youtubei.googleapis.com") ||
        eq(name, len, "youtube.googleapis.com") || eq(name, len, "www.youtube-nocookie.com"))
        return "restrict.youtube.com";
    if (eq(name, len, "www.bing.com") || eq(name, len, "bing.com"))
        return "strict.bing.com";
    if (eq(name, len, "duckduckgo.com") || eq(name, len, "www.duckduckgo.com") ||
        eq(name, len, "start.duckduckgo.com") || eq(name, len, "html.duckduckgo.com"))
        return "safe.duckduckgo.com";
    return NULL;
}

bool lumen_is_bypass_domain(const char *name, size_t len)
{
    static const char *const exact[] = {
        "use-application-dns.net",  // Firefox: disables automatic DoH when NXDOMAIN
        "mask.icloud.com",          // iCloud Private Relay
        "mask-h2.icloud.com",
        "mask-api.icloud.com",
        "doh.opendns.com",
        "chrome.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "dns.quad9.net",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "doh.cleanbrowsing.org",
        "dns.nextdns.io",
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++)
        if (eq(name, len, exact[i])) return true;
    // whole zones that only serve encrypted DNS
    if (ends_with_label(name, len, "cloudflare-dns.com")) return true;
    if (ends_with_label(name, len, "dns.nextdns.io")) return true;
    return false;
}

// The phone profile (Android Private DNS) must resolve this one name, or the
// phone loses internet at home. It only serves CleanBrowsing's Family filter,
// so letting it through never opens an unfiltered path. Exact match on purpose.
static bool is_family_resolver(const char *name, size_t len)
{
    return eq(name, len, "family-filter-dns.cleanbrowsing.org");
}

bool lumen_private_allowed(const char *name, size_t len)
{
    return ends_with_label(name, len, "plex.direct");
}

lumen_decision_t lumen_decide(const lumen_policy_t *p, const char *name, size_t len)
{
    lumen_decision_t d = {LUMEN_VERDICT_FORWARD, LUMEN_REASON_NONE, NULL};

    if (eq(name, len, "lumen.local") || eq(name, len, "lumen.lan") || eq(name, len, "lumen")) {
        d.verdict = LUMEN_VERDICT_LOCAL; d.reason = LUMEN_REASON_LOCAL;
        return d;
    }
    if (is_family_resolver(name, len)) return d;
    // Zero tolerance: nothing the user configures can open what the public
    // adult / bypass lists or the bypass rules block.
    if (p->block_bypass && lumen_is_bypass_domain(name, len)) {
        d.verdict = LUMEN_VERDICT_NXDOMAIN; d.reason = LUMEN_REASON_BYPASS;
        return d;
    }
    if (lumen_set_match_suffix(p->blocklist, name, len, NULL)) {
        d.verdict = LUMEN_VERDICT_BLOCK; d.reason = LUMEN_REASON_BLOCKLIST;
        return d;
    }
    // The allow list only carves exceptions out of the family's own deny list
    // (deny school.example, allow classroom.school.example).
    bool allowed = lumen_set_match_suffix(p->allowlist, name, len, NULL);
    if (!allowed && lumen_set_match_suffix(p->denylist, name, len, NULL)) {
        d.verdict = LUMEN_VERDICT_BLOCK; d.reason = LUMEN_REASON_DENYLIST;
        return d;
    }
    if (p->safesearch) {
        const char *t = lumen_safesearch_target(name, len);
        if (t) {
            d.verdict = LUMEN_VERDICT_SAFESEARCH; d.reason = LUMEN_REASON_SAFESEARCH;
            d.safesearch_target = t;
            return d;
        }
    }
    if (allowed) d.reason = LUMEN_REASON_ALLOWLIST;
    return d;
}
