// SPDX-License-Identifier: GPL-3.0-or-later
// DNS over HTTPS client (RFC 8484, GET) for the family resolvers. The address
// is fixed and the certificate is checked against the resolver's name, so
// neither the internet provider nor a machine in the middle can read or forge.
#include <stdio.h>
#include <string.h>

#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "lumen.h"

static const char *TAG = "doh";

#define TIMEOUT_MS 2500
#define REST_US    (30LL * 1000000)   // a resolver that failed waits before being asked again
#define MAX_TRY    (LUMEN_MAX_UPSTREAMS + 2)
#define MAX_REST   12

// Last resort. When every family resolver has been silent for this long, plain
// (unfiltered) resolvers keep the house online: still encrypted, still checked
// by certificate. The lists on the board, SafeSearch and the rest stay on, and
// a watcher goes back to the family resolvers as soon as one of them answers.
#define OPEN_AFTER_US (20LL * 1000000)
#define WATCH_MS      5000
#define WATCH_ANS     4096
static const resolver_t OPEN[] = {
    {"1.1.1.1", "cloudflare-dns.com", "/dns-query"},
    {"8.8.8.8", "dns.google", "/dns-query"},
};
static volatile int64_t s_down_since;   // every family resolver failed since then, 0 = fine
static volatile bool s_open;            // plain resolvers are answering in their place

bool doh_fallback(void) { return s_open; }

struct doh {
    esp_http_client_handle_t http;
    const resolver_t *at;     // who `http` is connected to
    bool used;                // the link already carried an answer
    uint8_t *ans;
    size_t len, size;
    bool too_big;
};

static struct { const resolver_t *r; volatile int64_t until; } s_rest[MAX_REST];

static bool resting(const resolver_t *r)
{
    for (int i = 0; i < MAX_REST; i++)
        if (s_rest[i].r == r) return esp_timer_get_time() < s_rest[i].until;
    return false;
}

static void set_rest(const resolver_t *r, bool down)
{
    for (int i = 0; i < MAX_REST; i++) {
        if (s_rest[i].r && s_rest[i].r != r) continue;
        if (!down && !s_rest[i].r) return;
        s_rest[i].until = down ? esp_timer_get_time() + REST_US : 0;
        s_rest[i].r = r;
        return;
    }
}

static esp_err_t on_http(esp_http_client_event_t *e)
{
    doh_t *h = e->user_data;
    if (e->event_id != HTTP_EVENT_ON_DATA || !h->ans) return ESP_OK;
    if (h->len + (size_t)e->data_len > h->size) { h->too_big = true; return ESP_OK; }
    memcpy(h->ans + h->len, e->data, (size_t)e->data_len);
    h->len += (size_t)e->data_len;
    return ESP_OK;
}

static void hang_up(doh_t *h)
{
    if (h->http) esp_http_client_cleanup(h->http);
    h->http = NULL;
    h->at = NULL;
    h->used = false;
}

static size_t b64url(const uint8_t *in, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t k = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[k++] = t[v >> 18];
        out[k++] = t[(v >> 12) & 63];
        if (i + 1 < n) out[k++] = t[(v >> 6) & 63];
        if (i + 2 < n) out[k++] = t[v & 63];
    }
    out[k] = '\0';
    return k;
}

static size_t exchange(doh_t *h, const resolver_t *r, const uint8_t *q, size_t len, uint8_t *ans, size_t size)
{
    char url[800];
    int n = snprintf(url, sizeof(url), "https://%s%s?dns=", r->ip, r->path);
    b64url(q, len, url + n);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (h->at != r) hang_up(h);
        if (!h->http) {
            esp_http_client_config_t cfg = {
                .url = url,
                .common_name = r->host,       // SNI and certificate name
                .crt_bundle_attach = esp_crt_bundle_attach,
                .event_handler = on_http,
                .user_data = h,
                .timeout_ms = TIMEOUT_MS,
                .buffer_size = 2048,
                .buffer_size_tx = 1400,
                .keep_alive_enable = true,
                .disable_auto_redirect = true,
                .user_agent = "lumen-dns",
            };
            h->http = esp_http_client_init(&cfg);
            if (!h->http) return 0;
            h->at = r;
        } else if (esp_http_client_set_url(h->http, url) != ESP_OK) {
            hang_up(h);
            continue;
        }
        esp_http_client_set_header(h->http, "Host", r->host);
        esp_http_client_set_header(h->http, "Accept", "application/dns-message");
        h->ans = ans;
        h->size = size;
        h->len = 0;
        h->too_big = false;
        esp_err_t err = esp_http_client_perform(h->http);
        int status = err == ESP_OK ? esp_http_client_get_status_code(h->http) : 0;
        bool whole = err == ESP_OK && esp_http_client_is_complete_data_received(h->http);
        h->ans = NULL;
        if (status == 200 && whole && !h->too_big && h->len >= 12 && (ans[2] & 0x80)) {
            h->used = true;
            return h->len;
        }
        bool stale = h->used && err != ESP_OK;   // the server closed an idle link: dial again
        ESP_LOGD(TAG, "%s: %s HTTP %d", r->ip, esp_err_to_name(err), status);
        hang_up(h);
        if (!stale) return 0;
    }
    return 0;
}

doh_t *doh_new(void) { return heap_caps_calloc(1, sizeof(doh_t), MALLOC_CAP_8BIT); }

// Asks `list` in order, skipping who failed a moment ago unless all of them did.
static size_t ask_any(doh_t *h, const resolver_t *const *list, int n, const uint8_t *wire, size_t len,
                      uint8_t *ans, size_t size)
{
    for (int pass = 0; pass < 2; pass++) {
        bool tried = false;
        for (int i = 0; i < n; i++) {
            if (pass == 0 && resting(list[i])) continue;
            tried = true;
            size_t got = exchange(h, list[i], wire, len, ans, size);
            if (got) {
                set_rest(list[i], false);
                return got;
            }
            if (h->too_big) return 0;   // alive, just not for us
            set_rest(list[i], true);
        }
        if (tried) break;   // everyone was resting: only then ask them anyway
    }
    return 0;
}

static size_t ask_family(doh_t *h, const uint8_t *wire, size_t len, uint8_t *ans, size_t size)
{
    // the family's choice first, then the factory ones
    const resolver_t *list[MAX_TRY];
    int n = 0;
    for (int i = 0; i < MAX_TRY; i++) {
        const char *ip = i < LUMEN_MAX_UPSTREAMS ? g_cfg.upstream[i]
                         : i == LUMEN_MAX_UPSTREAMS ? "1.1.1.3" : "185.228.168.168";
        const resolver_t *r = config_resolver(ip);
        for (int k = 0; r && k < n; k++) if (list[k] == r) r = NULL;
        if (r) list[n++] = r;
    }
    size_t got = ask_any(h, list, n, wire, len, ans, size);
    if (got || h->too_big) {
        if (s_open) ESP_LOGW(TAG, "family resolvers are back");
        s_down_since = 0;
        s_open = false;
    } else if (!s_down_since) {
        s_down_since = esp_timer_get_time();
    }
    return got;
}

static size_t ask_open(doh_t *h, const uint8_t *wire, size_t len, uint8_t *ans, size_t size)
{
    static const resolver_t *const list[] = {&OPEN[0], &OPEN[1]};
    size_t got = ask_any(h, list, 2, wire, len, ans, size);
    if (!got || s_open) return got;
    // First plain answer. If the whole internet was out and just came back, the
    // family resolvers are back too: they get the last word.
    size_t fam = ask_family(h, wire, len, ans, size);
    if (fam || h->too_big) return fam;
    ESP_LOGW(TAG, "no family resolver answers: using plain resolvers, lists stay on");
    s_open = true;
    return ask_any(h, list, 2, wire, len, ans, size);
}

size_t doh_ask(doh_t *h, const uint8_t *q, size_t len, uint8_t *ans, size_t ans_size, bool may_open)
{
    if (!h || len < 12 || len > 512) return 0;
    uint8_t wire[512];
    memcpy(wire, q, len);
    wire[0] = wire[1] = 0;   // RFC 8484: id 0
    int64_t down = s_down_since;
    size_t got = may_open && down && esp_timer_get_time() - down > OPEN_AFTER_US
                     ? ask_open(h, wire, len, ans, ans_size)
                     : ask_family(h, wire, len, ans, ans_size);
    if (got) {
        ans[0] = q[0];
        ans[1] = q[1];
    }
    return got;
}

// While the family resolvers are down, keeps asking them on its own, so the
// way back does not depend on anybody browsing (nor slows anybody down).
static void watch_task(void *arg)
{
    (void)arg;
    static const uint8_t root_ns[] = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1};
    doh_t *h = doh_new();
    uint8_t *ans = heap_caps_malloc(WATCH_ANS, MALLOC_CAP_SPIRAM);
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(WATCH_MS));
        if (!h || !ans || !s_down_since) continue;
        ask_family(h, root_ns, sizeof(root_ns), ans, WATCH_ANS);
        hang_up(h);
    }
}

void doh_start(void) { xTaskCreatePinnedToCore(watch_task, "doh_watch", 10240, NULL, 2, NULL, 1); }
