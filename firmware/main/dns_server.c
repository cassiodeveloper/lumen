// SPDX-License-Identifier: GPL-3.0-or-later
// DNS server: port 53 (UDP and TCP) for the house and a sealed UDP port for
// paired computers. Decides locally; the rest goes to the family resolvers over
// HTTPS, through a few workers that each keep a connection open.
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#include "lumen.h"

static const char *TAG = "dns";

#define MAX_JOBS        64
#define WORKERS         5
#define JOB_MAX_MS      5000    // by then the client gave up: do not bother
#define WARM_MS         25000
#define PKT_MAX         1500
#define SEAL_MAX        1232    // plain answer inside a sealed one
#define ANS_MAX         16384   // PSRAM; covers DNSSEC-heavy answers
#define BLOCK_TTL       300
#define RECENT_MAX      32
#define PROFILE_NAME    "_perfil.lumen.local"

// Overridable for the host test harness (test/dns_e2e).
#ifndef LUMEN_DNS_PORT
#define LUMEN_DNS_PORT 53
#endif

typedef struct {
    int sock;
    struct sockaddr_in to;
    bool sealed;
    seal_t seal;
} client_t;

typedef struct {
    bool used;
    client_t client;
    int64_t at_ms;
    const char *ss_target;     // SafeSearch: ask for this name instead
    lumen_dns_query_t q;
    uint16_t len;
    uint8_t pkt[512];          // the client's question
} job_t;

static job_t *s_jobs;
static QueueHandle_t s_queue;
static int s_sock, s_seal_sock;
static dns_stats_t s_stats;
#define COUNT(field) __atomic_fetch_add(&s_stats.field, 1, __ATOMIC_RELAXED)
static char s_recent[RECENT_MAX][64];
static bool s_recent_user[RECENT_MAX];   // blocked by the family's own deny list
static int s_recent_head, s_recent_n;
static SemaphoreHandle_t s_lock;

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static void note_blocked(const char *name, bool by_user)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    // browsers ask A and AAAA back to back: list each burst once
    int last = (s_recent_head - 1 + RECENT_MAX) % RECENT_MAX;
    if (s_recent_n && strncmp(s_recent[last], name, sizeof(s_recent[0]) - 1) == 0) {
        xSemaphoreGive(s_lock);
        return;
    }
    strlcpy(s_recent[s_recent_head], name, sizeof(s_recent[0]));
    s_recent_user[s_recent_head] = by_user;
    s_recent_head = (s_recent_head + 1) % RECENT_MAX;
    if (s_recent_n < RECENT_MAX) s_recent_n++;
    xSemaphoreGive(s_lock);
}

int dns_recent_blocked(char (*out)[64], bool *by_user, int max)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int n = s_recent_n < max ? s_recent_n : max;
    for (int i = 0; i < n; i++) {
        int idx = (s_recent_head - 1 - i + RECENT_MAX) % RECENT_MAX;
        memcpy(out[i], s_recent[idx], 64);
        if (by_user) by_user[i] = s_recent_user[idx];
    }
    xSemaphoreGive(s_lock);
    return n;
}

void dns_get_stats(dns_stats_t *out) { *out = s_stats; }

static void reply(const client_t *c, const uint8_t *buf, size_t len)
{
    uint8_t box[SEAL_MAX + 64];
    if (len && c->sealed) {
        len = pair_seal(&c->seal, buf, len, box, sizeof(box));
        buf = box;
    }
    if (len) sendto(c->sock, buf, len, 0, (const struct sockaddr *)&c->to, sizeof(c->to));
}

// A repeated packet of a paired computer gets its answer, but is not counted.
static bool counts(const client_t *c) { return !c->sealed || c->seal.fresh; }

// Answers what can be decided on the device (blocks, bypass, lumen.local,
// our own reverse name). Returns the response length, or 0 when the query
// must go upstream; `d` then says how (plain or SafeSearch).
static size_t answer_locally(const client_t *c, const uint8_t *pkt, const lumen_dns_query_t *q,
                             lumen_decision_t *d, uint8_t *out, size_t out_size)
{
    uint32_t ip = net_ipv4();
    if (q->qtype == LUMEN_DNS_TYPE_PTR && ip) {
        char rev[40];
        size_t rn = lumen_reverse_name((const uint8_t *)&ip, rev, sizeof(rev));
        if (rn && rn == q->name_len && memcmp(rev, q->name, rn) == 0) {
            if (counts(c)) COUNT(local);
            return lumen_dns_build_ptr(pkt, q, "lumen.lan", 300, out, out_size);
        }
    }
    *d = blocklist_decide(q->name, q->name_len);
    switch (d->verdict) {
    case LUMEN_VERDICT_LOCAL:
        if (counts(c)) COUNT(local);
        return lumen_dns_build_a(pkt, q, (const uint8_t *)&ip, 60, out, out_size);
    case LUMEN_VERDICT_BLOCK:
        if (counts(c)) {
            COUNT(blocked);
            note_blocked(q->name, d->reason == LUMEN_REASON_DENYLIST);
        }
        ESP_LOGI(TAG, "BLOCK %s", q->name);
        return lumen_dns_build_blocked(pkt, q, false, BLOCK_TTL, out, out_size);
    case LUMEN_VERDICT_NXDOMAIN:
        if (counts(c)) COUNT(bypass);
        ESP_LOGI(TAG, "BYPASS %s", q->name);
        return lumen_dns_build_blocked(pkt, q, true, BLOCK_TTL, out, out_size);
    default:
        return 0;
    }
}

static bool is_own(const client_t *c)
{
    return ntohl(c->to.sin_addr.s_addr) >> 24 == 127 || c->to.sin_addr.s_addr == net_ipv4();
}

// Without any list on the board, the family resolvers are the only filter, so
// the last resort stays closed for the house. Our own questions may always use
// it: that is how the lists get downloaded.
static bool may_open(const client_t *c)
{
    if (is_own(c)) return true;
    blocklist_info_t bi;
    blocklist_get_info(&bi);
    return bi.hashes > 0;
}

// Asks the resolvers and builds what the client gets. 0 = nobody answered.
static size_t resolve(doh_t *doh, const uint8_t *pkt, size_t len, const lumen_dns_query_t *q,
                      const char *ss_target, uint8_t *up, uint8_t *out, size_t size, bool open)
{
    size_t n;
    if (ss_target) {
        uint8_t fwd[512];
        COUNT(safesearch);
        size_t f = lumen_dns_rewrite_question(pkt, q, ss_target, fwd, sizeof(fwd));
        n = f ? doh_ask(doh, fwd, f, up, size, open) : 0;
        if (n && !lumen_dns_points_private(up, n))
            return lumen_dns_build_cname_answer(q, ss_target, up, n, out, size);
    } else {
        COUNT(forwarded);
        n = doh_ask(doh, pkt, len, out, size, open);   // the id is kept as is
        if (n && (lumen_private_allowed(q->name, q->name_len) || !lumen_dns_points_private(out, n)))
            return n;
    }
    if (n) {
        ESP_LOGW(TAG, "PRIVATE %s", q->name);
        return lumen_dns_build_blocked(pkt, q, true, BLOCK_TTL, out, size);
    }
    COUNT(upstream_timeouts);
    COUNT(servfail);
    return 0;
}

static void worker_task(void *arg)
{
    bool first = arg != NULL;
    doh_t *doh = doh_new();
    uint8_t *up = heap_caps_calloc(1, ANS_MAX, MALLOC_CAP_SPIRAM);
    uint8_t *out = heap_caps_calloc(1, ANS_MAX, MALLOC_CAP_SPIRAM);
    if (!doh || !up || !out) {
        ESP_LOGE(TAG, "no memory for a worker");
        vTaskDelete(NULL);
    }
    for (;;) {
        job_t *j;
        if (xQueueReceive(s_queue, &j, first ? pdMS_TO_TICKS(WARM_MS) : portMAX_DELAY) != pdTRUE) {
            // keeps one connection warm, so the first page after a pause opens fast
            static const uint8_t root_ns[] = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1};
            doh_ask(doh, root_ns, sizeof(root_ns), up, ANS_MAX, false);
            continue;
        }
        if (now_ms() - j->at_ms < JOB_MAX_MS) {
            size_t n = resolve(doh, j->pkt, j->len, &j->q, j->ss_target, up, out, ANS_MAX, may_open(&j->client));
            size_t limit = j->client.sealed ? SEAL_MAX : lumen_dns_udp_limit(j->pkt, j->len, &j->q);
            if (!n) n = lumen_dns_build_rcode(j->pkt, &j->q, LUMEN_RCODE_SERVFAIL, out, ANS_MAX);
            else if (n > limit) n = lumen_dns_build_truncated(j->pkt, &j->q, out, ANS_MAX);
            reply(&j->client, out, n);
        } else {
            COUNT(dropped);
        }
        __atomic_store_n(&j->used, false, __ATOMIC_RELEASE);
    }
}

static void handle_query(const uint8_t *pkt, size_t len, const client_t *c)
{
    static uint8_t out[SEAL_MAX];   // only the dns task runs this
    lumen_dns_query_t q;
    if (!lumen_dns_parse_query(pkt, len, &q)) { COUNT(dropped); return; }

    if (c->sealed && q.qtype == LUMEN_DNS_TYPE_TXT && strcmp(q.name, PROFILE_NAME) == 0) {
        size_t an;
        const uint8_t *app = lumen_dns_edns_option(pkt, len, &q, LUMEN_EDNS_APP, &an);
        if (app) pair_note_app(&c->seal, app, an);
        reply(c, out, lumen_dns_build_txt(pkt, &q, g_catholic ? "catholic=1" : "catholic=0", 0,
                                          out, sizeof(out)));
        return;
    }
    if (counts(c)) COUNT(queries);
    if (counts(c) && !is_own(c)) COUNT(others);

    lumen_decision_t d = {0};
    size_t n = answer_locally(c, pkt, &q, &d, out, sizeof(out));
    if (n) { reply(c, out, n); return; }
    if (len > sizeof(s_jobs->pkt)) { COUNT(dropped); return; }

    job_t *j = NULL;
    for (int i = 0; i < MAX_JOBS; i++) {
        job_t *k = &s_jobs[i];
        if (!__atomic_load_n(&k->used, __ATOMIC_ACQUIRE)) { if (!j) j = k; continue; }
        // the client asked again while we work on it: one answer is enough
        if (!c->sealed && !k->client.sealed && k->q.id == q.id && k->client.to.sin_port == c->to.sin_port &&
            k->client.to.sin_addr.s_addr == c->to.sin_addr.s_addr && strcmp(k->q.name, q.name) == 0 &&
            k->q.qtype == q.qtype) return;
    }
    if (!j) {
        COUNT(servfail);
        reply(c, out, lumen_dns_build_rcode(pkt, &q, LUMEN_RCODE_SERVFAIL, out, sizeof(out)));
        return;
    }
    j->client = *c;
    j->at_ms = now_ms();
    j->ss_target = d.verdict == LUMEN_VERDICT_SAFESEARCH ? d.safesearch_target : NULL;
    j->q = q;
    j->len = (uint16_t)len;
    memcpy(j->pkt, pkt, len);
    __atomic_store_n(&j->used, true, __ATOMIC_RELEASE);
    xQueueSend(s_queue, &j, 0);   // as many slots as jobs: never full
}

static int udp_socket(uint16_t port)
{
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return -1;
    if (port) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port),
                                .sin_addr.s_addr = htonl(INADDR_ANY)};
        if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    }
    return s;
}

static void dns_task(void *arg)
{
    (void)arg;
    static uint8_t buf[PKT_MAX], plain[PKT_MAX];
    s_sock = udp_socket(LUMEN_DNS_PORT);
    s_seal_sock = udp_socket(LUMEN_SEAL_PORT);
    if (s_sock < 0 || s_seal_sock < 0) {
        ESP_LOGE(TAG, "socket setup failed");
        vTaskDelete(NULL);
    }
    ESP_LOGI(TAG, "listening on UDP %d and %d (paired), first resolver %s", LUMEN_DNS_PORT,
             LUMEN_SEAL_PORT, g_cfg.upstream[0]);
    for (;;) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s_sock, &rd);
        FD_SET(s_seal_sock, &rd);
        if (select((s_sock > s_seal_sock ? s_sock : s_seal_sock) + 1, &rd, NULL, NULL, NULL) <= 0) continue;
        client_t c = {0};
        socklen_t fl = sizeof(c.to);
        if (FD_ISSET(s_sock, &rd)) {
            c.sock = s_sock;
            int n = recvfrom(s_sock, buf, sizeof(buf), 0, (struct sockaddr *)&c.to, &fl);
            if (n > 0) handle_query(buf, (size_t)n, &c);
        }
        fl = sizeof(c.to);
        if (FD_ISSET(s_seal_sock, &rd)) {
            c.sock = s_seal_sock;
            c.sealed = true;
            int n = recvfrom(s_seal_sock, buf, sizeof(buf), 0, (struct sockaddr *)&c.to, &fl);
            size_t len = n > 0 ? pair_open(buf, (size_t)n, plain, sizeof(plain), &c.seal) : 0;
            if (len) handle_query(plain, len, &c);
        }
    }
}

// ------------------------------------------------------------------ TCP --
// DNS over TCP (RFC 7766): clients fall back to it for big answers. One
// connection at a time.

#define TCP_MAX      ANS_MAX
#define TCP_TIMEOUT  3

static bool read_full(int s, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = recv(s, buf + got, n - got, 0);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static bool send_msg(int s, const uint8_t *buf, size_t n)
{
    uint8_t hdr[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    return send(s, hdr, 2, 0) == 2 && send(s, buf, n, 0) == (int)n;
}

static void set_timeout(int s)
{
    struct timeval tv = {.tv_sec = TCP_TIMEOUT};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void tcp_task(void *arg)
{
    (void)arg;
    uint8_t *in = heap_caps_calloc(1, TCP_MAX, MALLOC_CAP_SPIRAM);
    uint8_t *up = heap_caps_calloc(1, TCP_MAX, MALLOC_CAP_SPIRAM);
    uint8_t *out = heap_caps_calloc(1, TCP_MAX, MALLOC_CAP_SPIRAM);
    doh_t *doh = doh_new();
    int ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(LUMEN_DNS_PORT),
                            .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (!in || !up || !out || !doh || ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) < 0 ||
        listen(ls, 4) < 0) {
        ESP_LOGE(TAG, "TCP 53 setup failed");
        vTaskDelete(NULL);
    }
    ESP_LOGI(TAG, "listening on TCP %d", LUMEN_DNS_PORT);
    for (;;) {
        client_t who = {0};
        socklen_t wl = sizeof(who.to);
        int c = accept(ls, (struct sockaddr *)&who.to, &wl);
        if (c < 0) continue;
        set_timeout(c);
        uint8_t hdr[2];
        while (read_full(c, hdr, 2)) {   // clients may send several queries
            size_t len = (size_t)((hdr[0] << 8) | hdr[1]);
            if (len < 12 || len > TCP_MAX || !read_full(c, in, len)) break;
            lumen_dns_query_t q;
            if (!lumen_dns_parse_query(in, len, &q)) { COUNT(dropped); break; }
            COUNT(queries);
            lumen_decision_t d = {0};
            size_t n = answer_locally(&who, in, &q, &d, out, TCP_MAX);
            if (!n) n = resolve(doh, in, len, &q, d.verdict == LUMEN_VERDICT_SAFESEARCH ? d.safesearch_target : NULL,
                                up, out, TCP_MAX, may_open(&who));
            if (!n) n = lumen_dns_build_rcode(in, &q, LUMEN_RCODE_SERVFAIL, out, TCP_MAX);
            if (!send_msg(c, out, n)) break;
        }
        close(c);
    }
}

void dns_server_start(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_jobs = heap_caps_calloc(MAX_JOBS, sizeof(job_t), MALLOC_CAP_SPIRAM);
    s_queue = xQueueCreate(MAX_JOBS, sizeof(job_t *));
    if (!s_jobs || !s_queue) {
        ESP_LOGE(TAG, "no memory for the DNS server");
        return;
    }
    // The queue wakes the highest priority waiter: with one step between the
    // workers, light traffic always reuses the same, already open, connection.
    for (int i = 0; i < WORKERS; i++)
        xTaskCreatePinnedToCore(worker_task, "dns_up", 10240, i ? NULL : (void *)1, 2 + WORKERS - i, NULL, i & 1);
    doh_start();
    xTaskCreatePinnedToCore(dns_task, "dns", 6144, NULL, 8, NULL, 0);
    xTaskCreatePinnedToCore(tcp_task, "dns_tcp", 10240, NULL, 5, NULL, 0);
}
