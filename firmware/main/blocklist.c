// SPDX-License-Identifier: GPL-3.0-or-later
// Public blocklist: download, hash, keep in PSRAM, persist to flash.
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "lumen.h"

static const char *TAG = "blocklist";

#define STORE_MAGIC   0x314E4D4CU   // "LMN1"
#define STORE_DATA_AT 4096

typedef struct {
    uint32_t magic;
    uint32_t count;
    uint32_t crc;
    uint32_t reserved;
    int64_t built;
    uint32_t list_count[LUMEN_MAX_LISTS];
} store_hdr_t;

static SemaphoreHandle_t s_mutex;
static lumen_set_t s_public;          // items in PSRAM (always s_arena)
// One fixed PSRAM block for the public list, taken at boot before anything
// else. Allocating ~6 MB later fails once other PSRAM users fragment the heap,
// and two copies never fit in 8 MB anyway.
static uint64_t *s_arena;
static lumen_set_t s_allow, s_deny;   // internal RAM
static uint64_t s_allow_buf[LUMEN_MAX_USER], s_deny_buf[LUMEN_MAX_USER];
static blocklist_info_t s_info;
static TaskHandle_t s_task;
static bool s_saved;                  // flash holds a good copy of the current list
static esp_partition_mmap_handle_t s_map;
static bool s_mapped;                 // lookups are being answered from the flash copy
static volatile bool s_force;         // "update now" was pressed

static const esp_partition_t *store_part(void)
{
    return esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "blocklist");
}

// ------------------------------------------------------------ persistence --

static bool store_header(const esp_partition_t *p, store_hdr_t *h)
{
    return p && esp_partition_read(p, 0, h, sizeof(*h)) == ESP_OK && h->magic == STORE_MAGIC &&
           h->count && h->count <= LUMEN_MAX_HASHES && STORE_DATA_AT + (size_t)h->count * 8 <= p->size;
}

// Flash copy -> s_arena. Nobody may be reading the arena.
static bool store_load(void)
{
    const esp_partition_t *p = store_part();
    store_hdr_t h;
    lumen_set_t set;
    s_saved = false;
    if (!s_arena) return false;
    if (!store_header(p, &h)) { ESP_LOGW(TAG, "no saved list in flash yet"); return false; }
    if (esp_partition_read(p, STORE_DATA_AT, s_arena, (size_t)h.count * 8) != ESP_OK ||
        esp_rom_crc32_le(0, (const uint8_t *)s_arena, h.count * 8) != h.crc) {
        ESP_LOGE(TAG, "saved list is corrupt, ignoring");
        return false;
    }
    lumen_set_init(&set, s_arena, h.count);
    set.count = h.count;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_public = set;
    s_info.hashes = h.count;
    s_info.last_update = h.built;
    memcpy(s_info.list_count, h.list_count, sizeof(h.list_count));
    xSemaphoreGive(s_mutex);
    s_saved = true;
    ESP_LOGI(TAG, "loaded %lu hashes from flash", (unsigned long)h.count);
    return true;
}

static esp_err_t store_write(const lumen_set_t *s, const uint32_t *list_count, int64_t built)
{
    const esp_partition_t *p = store_part();
    if (!p) return ESP_ERR_NOT_FOUND;
    size_t bytes = s->count * 8;
    if (STORE_DATA_AT + bytes > p->size) return ESP_ERR_NO_MEM;
    size_t erase = (STORE_DATA_AT + bytes + 4095) & ~4095u;
    esp_err_t err = esp_partition_erase_range(p, 0, erase);
    if (err != ESP_OK) return err;

    // copy through an internal-RAM bounce buffer (source lives in PSRAM)
    uint8_t *bounce = heap_caps_malloc(4096, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!bounce) return ESP_ERR_NO_MEM;
    const uint8_t *src = (const uint8_t *)s->items;
    for (size_t off = 0; off < bytes && err == ESP_OK; off += 4096) {
        size_t n = bytes - off < 4096 ? bytes - off : 4096;
        memcpy(bounce, src + off, n);
        err = esp_partition_write(p, STORE_DATA_AT + off, bounce, n);
    }
    free(bounce);
    if (err != ESP_OK) return err;

    // header last: a power cut mid-write leaves no valid header
    store_hdr_t h = {
        .magic = STORE_MAGIC,
        .count = (uint32_t)s->count,
        .crc = esp_rom_crc32_le(0, src, bytes),
        .built = built,
    };
    memcpy(h.list_count, list_count, sizeof(h.list_count));
    return esp_partition_write(p, 0, &h, sizeof(h));
}

static esp_err_t store_save(const lumen_set_t *s, const uint32_t *list_count, int64_t built)
{
    s_saved = false;
    esp_err_t err = store_write(s, list_count, built);
    s_saved = err == ESP_OK;
    return err;
}

// Answers straight from the flash copy while the arena is being rebuilt.
static bool serve_from_flash(void)
{
    const esp_partition_t *p = store_part();
    store_hdr_t h;
    const void *base;
    if (!store_header(p, &h) ||
        esp_partition_mmap(p, 0, STORE_DATA_AT + (size_t)h.count * 8, ESP_PARTITION_MMAP_DATA, &base, &s_map) != ESP_OK)
        return false;
    lumen_set_t set;
    lumen_set_init(&set, (uint64_t *)((const uint8_t *)base + STORE_DATA_AT), h.count);
    set.count = h.count;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_public = set;
    xSemaphoreGive(s_mutex);
    s_mapped = true;
    return true;
}

// Only once s_public points at the arena again.
static void leave_flash(void)
{
    if (s_mapped) esp_partition_munmap(s_map);
    s_mapped = false;
}

// ------------------------------------------------------------ user lists --

static void parse_user(const char *text, lumen_set_t *set, uint64_t *buf)
{
    lumen_set_init(set, buf, LUMEN_MAX_USER);
    const char *p = text;
    char name[LUMEN_MAX_NAME + 1];
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        size_t l = lumen_parse_list_line(p, n, name, sizeof(name));
        if (l) lumen_set_push(set, lumen_hash64(name, l));
        p += n;
        if (*p == '\n') p++;
    }
    lumen_set_finalize(set);
}

esp_err_t blocklist_reload_user(void)
{
    char *text = malloc(4096);
    if (!text) return ESP_ERR_NO_MEM;
    lumen_set_t a, d;
    static uint64_t abuf[LUMEN_MAX_USER], dbuf[LUMEN_MAX_USER];
    userlist_load(true, text, 4096);
    parse_user(text, &a, abuf);
    userlist_load(false, text, 4096);
    parse_user(text, &d, dbuf);
    free(text);

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    memcpy(s_allow_buf, abuf, a.count * 8);
    memcpy(s_deny_buf, dbuf, d.count * 8);
    lumen_set_init(&s_allow, s_allow_buf, LUMEN_MAX_USER);
    s_allow.count = a.count;
    lumen_set_init(&s_deny, s_deny_buf, LUMEN_MAX_USER);
    s_deny.count = d.count;
    xSemaphoreGive(s_mutex);
    ESP_LOGI(TAG, "user lists: %u allowed, %u denied", (unsigned)a.count, (unsigned)d.count);
    return ESP_OK;
}

// ---------------------------------------------------------------- lookup --

lumen_decision_t blocklist_decide(const char *name, size_t len)
{
    lumen_policy_t pol = {
        .blocklist = &s_public,
        .allowlist = &s_allow,
        .denylist = &s_deny,
        .safesearch = g_cfg.safesearch,
        .block_bypass = g_cfg.block_bypass,
    };
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    lumen_decision_t d = lumen_decide(&pol, name, len);
    xSemaphoreGive(s_mutex);
    return d;
}

void blocklist_get_info(blocklist_info_t *out)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    *out = s_info;
    xSemaphoreGive(s_mutex);
}

// -------------------------------------------------------------- download --

typedef struct {
    lumen_set_t *set;
    lumen_linebuf_t lb;
    uint32_t added;
    uint32_t dropped;
    bool full;
} dl_ctx_t;

static void on_line(const char *line, size_t len, void *arg)
{
    dl_ctx_t *c = arg;
    char name[LUMEN_MAX_NAME + 1];
    size_t n = lumen_parse_list_line(line, len, name, sizeof(name));
    if (!n) return;
    uint64_t h = lumen_hash64(name, n);
    if (!lumen_set_push(c->set, h)) {
        // full: squeeze out duplicates between lists once and try again
        if (!c->full) {
            lumen_set_finalize(c->set);
            c->full = c->set->count + 1024 > c->set->capacity;
        }
        if (c->full || !lumen_set_push(c->set, h)) { c->dropped++; return; }
    }
    c->added++;
}

static esp_err_t on_http(esp_http_client_event_t *e)
{
    dl_ctx_t *c = e->user_data;
    if (e->event_id == HTTP_EVENT_ON_DATA && esp_http_client_get_status_code(e->client) == 200)
        lumen_linebuf_feed(&c->lb, e->data, (size_t)e->data_len, on_line, c);
    return ESP_OK;
}

static bool download(const char *url, lumen_set_t *set, uint32_t *count, uint32_t *dropped)
{
    dl_ctx_t *c = calloc(1, sizeof(*c));
    if (!c) return false;
    c->set = set;
    lumen_linebuf_init(&c->lb);
    esp_http_client_config_t cfg = {
        .url = url,
        .event_handler = on_http,
        .user_data = c,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 20000,
        .buffer_size = 4096,
        .max_redirection_count = 5,
        .user_agent = "lumen-dns/" "0.1",
    };
    esp_http_client_handle_t h = esp_http_client_init(&cfg);
    esp_err_t err = esp_http_client_perform(h);
    int status = esp_http_client_get_status_code(h);
    bool whole = esp_http_client_is_complete_data_received(h);
    esp_http_client_cleanup(h);
    if (whole) lumen_linebuf_flush(&c->lb, on_line, c);   // cut short, the last line may be half a name
    // No minimum size: a list may shrink on purpose. But an empty one is a failure.
    bool ok = err == ESP_OK && status == 200 && whole && c->added > 0;
    if (ok) ESP_LOGI(TAG, "%s -> %lu domains%s", url, (unsigned long)c->added,
                     c->dropped ? " (list full, some dropped)" : "");
    else ESP_LOGW(TAG, "%s failed: %s, HTTP %d, %lu domains%s", url, esp_err_to_name(err), status,
                  (unsigned long)c->added, whole ? "" : ", cut short");
    *count = c->added;
    *dropped += c->dropped;
    free(c);
    return ok;
}

static void finish(const char *error)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    strlcpy(s_info.last_error, error, sizeof(s_info.last_error));
    s_info.updating = false;
    xSemaphoreGive(s_mutex);
}

// Rebuilds the list from the internet. A source that fails never opens anything:
// the others are refreshed and every old entry stays until all of them answer.
// Returns true when nothing is left to retry.
static bool run_update(void)
{
    int64_t t0 = esp_timer_get_time();
    if (!s_arena) { finish("sem memoria PSRAM"); return false; }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_info.updating = true;
    xSemaphoreGive(s_mutex);

    // 1. a good copy of the current list must be in flash before we touch it.
    // Still mapped after a failed try, the flash copy is the one in use: saving
    // it over itself would erase the only list we have.
    bool had = s_public.count > 0;
    if (had && !s_mapped && !s_saved && store_save(&s_public, s_info.list_count, s_info.last_update) != ESP_OK) {
        s_info.kept = true;
        finish("não consegui guardar a cópia da lista atual");
        return false;
    }
    if (had && !s_mapped && !serve_from_flash()) {
        s_info.kept = true;
        finish("não consegui ler a cópia da lista atual");
        return false;
    }

    // 2. download into the arena; lookups keep working from the flash copy
    lumen_set_t fresh;
    lumen_set_init(&fresh, s_arena, LUMEN_MAX_HASHES);
    uint32_t counts[LUMEN_MAX_LISTS] = {0};
    bool oks[LUMEN_MAX_LISTS] = {0};
    int ok_lists = 0, enabled = 0;
    uint32_t dropped = 0;
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) {
        if (!g_cfg.list_on[i] || !g_cfg.list_url[i][0]) { oks[i] = true; continue; }
        enabled++;
        const char *from[] = {g_cfg.list_url[i], g_cfg.list_url[i], config_list_reserve(i)};
        for (int attempt = 0; attempt < 3 && from[attempt] && !oks[i]; attempt++) {
            if (attempt) vTaskDelay(pdMS_TO_TICKS(3000));
            // what a failed attempt left behind belongs to the same list: harmless
            oks[i] = download(from[attempt], &fresh, &counts[i], &dropped);
        }
        ok_lists += oks[i];
    }
    bool all = ok_lists == enabled;

    lumen_set_finalize(&fresh);

    // 3. something failed: what we had stays, plus whatever arrived. If nothing
    // did, or both do not fit together, back to the list we had
    bool merged = !all && had && ok_lists && !dropped && lumen_set_merge(&fresh, &s_public);
    if (!all && !merged && (had || !ok_lists)) {
        ESP_LOGE(TAG, "%d list(s) failed, keeping the previous version", enabled - ok_lists);
        bool back = !had || store_load();
        xSemaphoreTake(s_mutex, portMAX_DELAY);
        memcpy(s_info.list_ok, oks, sizeof(oks));
        s_info.kept = had;
        xSemaphoreGive(s_mutex);
        // should the flash read ever fail, keep answering from the mapped copy
        if (back) leave_flash();
        finish(had ? "atualização incompleta, versão anterior mantida" : "nenhuma lista baixou");
        return false;
    }

    fresh.capacity = fresh.count;
    time_t now = time(NULL);
    int64_t built = now > 1700000000 ? (int64_t)now : 0;
    if (merged) {   // the date of the last complete update: a restart tries again soon
        built = s_info.last_update;
        for (int i = 0; i < LUMEN_MAX_LISTS; i++) if (!oks[i]) counts[i] = s_info.list_count[i];
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_public = fresh;
    s_info.hashes = fresh.count;
    s_info.last_update = built;
    memcpy(s_info.list_prev, s_info.list_count, sizeof(counts));
    memcpy(s_info.list_count, counts, sizeof(counts));
    memcpy(s_info.list_ok, oks, sizeof(oks));
    s_info.kept = merged;
    xSemaphoreGive(s_mutex);
    leave_flash();

    esp_err_t err = store_save(&fresh, counts, built);
    ESP_LOGI(TAG, "list ready: %u unique hashes in %lld ms, saved to flash: %s",
             (unsigned)fresh.count, (esp_timer_get_time() - t0) / 1000, esp_err_to_name(err));
    char msg[sizeof(s_info.last_error)] = "";
    if (!all) snprintf(msg, sizeof(msg), "%d lista(s) falharam", enabled - ok_lists);
    else if (dropped)
        snprintf(msg, sizeof(msg), "limite de %u dominios atingido, %lu ficaram de fora",
                 (unsigned)LUMEN_MAX_HASHES, (unsigned long)dropped);
    finish(msg);
    return all;
}

static void updater_task(void *arg)
{
    // first run: right away if nothing is cached, otherwise after a short delay
    uint32_t wait_ms = s_public.count ? 60 * 1000 : 3000;
    bool retry = false;
    for (int i = 0; i < LUMEN_MAX_LISTS; i++)   // saved while a source was down
        if (g_cfg.list_url[i][0] && !s_info.list_count[i]) retry = true;
    uint32_t backoff_h = 1;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(wait_ms));
        time_t now = time(NULL);
        bool due = s_force || retry || !s_info.last_update || now < 1700000000 ||
                   now - s_info.last_update >= (time_t)g_cfg.update_hours * 3600;
        s_force = false;
        wait_ms = 60 * 60 * 1000;   // re-check hourly
        if (!due) continue;
        retry = !run_update();
        // a source that stays down is asked again in 1 h, 2 h, 4 h ... up to a day
        backoff_h = retry ? (backoff_h < 24 ? backoff_h : 24) : 1;
        wait_ms *= backoff_h;
        if (retry) backoff_h *= 2;
    }
}

void blocklist_request_update(void)
{
    if (!s_task) return;
    s_force = true;
    xTaskNotifyGive(s_task);
}

void blocklist_init(void)
{
    s_mutex = xSemaphoreCreateMutex();
    lumen_set_init(&s_public, NULL, 0);
    s_arena = heap_caps_malloc((size_t)LUMEN_MAX_HASHES * 8, MALLOC_CAP_SPIRAM);
    if (!s_arena) ESP_LOGE(TAG, "PSRAM alloc failed for the list (%u hashes)", (unsigned)LUMEN_MAX_HASHES);
    lumen_set_init(&s_allow, s_allow_buf, LUMEN_MAX_USER);
    lumen_set_init(&s_deny, s_deny_buf, LUMEN_MAX_USER);
    store_load();
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) s_info.list_ok[i] = s_info.list_count[i] > 0;
    blocklist_reload_user();
}

void blocklist_start_updater(void)
{
    xTaskCreatePinnedToCore(updater_task, "bl_update", 8192, NULL, 3, &s_task, 1);
}
