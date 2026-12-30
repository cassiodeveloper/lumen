// SPDX-License-Identifier: GPL-3.0-or-later
// Paired computers: keys, and the sealed DNS channel between them and us.
//
//   question  "LMN1" id[4] nonce[12] ciphertext tag[16]     sealed with key_c
//   answer    "LMN2" nonce[12] ciphertext tag[16]           sealed with key_s
//
// The associated data of a question is its 20 byte header. The one of an answer
// is "LMN2" + id + the question's nonce, so an answer only fits its question.
//
// From app 0.1.9 on, the first 8 bytes of a question's nonce are a counter that
// only goes up (big endian, ns since 1970). A packet recorded and sent again is
// answered (its sender cannot read the answer) but leaves no trace in the panel.
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/gcm.h"
#include "mbedtls/pkcs5.h"
#include "nvs.h"

#include "lumen.h"

static const char *TAG = "pair";

#define PENDING_US (10LL * 60 * 1000000)
#define KDF_SALT   "LUMEN-PAIR-1"
#define KDF_ROUNDS 4096

typedef struct {
    uint8_t id[4];
    uint8_t key_c[32], key_s[32];
    int64_t created;
} pair_t;

static pair_t s_pairs[LUMEN_MAX_PAIRS];
static int s_n;
typedef struct {
    uint8_t id[4];
    char ver[LUMEN_APP_VER], name[LUMEN_APP_NAME];
} app_t;
static app_t s_apps[LUMEN_MAX_PAIRS];     // same order as s_pairs, empty = never told
static int64_t s_seen[LUMEN_MAX_PAIRS];   // esp_timer time, 0 = never
static uint64_t s_last[LUMEN_MAX_PAIRS];  // newest counter heard
static uint64_t s_kept[LUMEN_MAX_PAIRS];  // the one in flash, renewed once an hour
static pair_t s_pending;
static int64_t s_pending_until;
static SemaphoreHandle_t s_lock;

static esp_err_t save(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("lumen", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    if (s_n) err = nvs_set_blob(h, "pairs", s_pairs, sizeof(pair_t) * (size_t)s_n);
    else {
        err = nvs_erase_key(h, "pairs");
        if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK;
    }
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

// Version and name live in their own key: the pairs blob keeps its size, so
// computers linked before 0.1.13 stay linked.
static esp_err_t save_apps(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("lumen", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, "apps", s_apps, sizeof(s_apps));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

typedef struct {
    uint8_t id[4];
    uint32_t zero;
    uint64_t last;
} counter_t;

static bool has_counter(const app_t *a) { return lumen_version_num(a->ver) >= lumen_version_num("0.1.9"); }

// Is this packet newer than all before it? The mark survives a restart (give or
// take an hour), so pulling the plug does not make old packets good again.
static bool advance(int i, const uint8_t nonce[12])
{
    uint64_t ctr = 0;
    for (int k = 0; k < 8; k++) ctr = ctr << 8 | nonce[k];
    time_t t = time(NULL);
    if (!lumen_counter_fresh(&s_last[i], ctr, t > 1700000000 ? (uint64_t)t * 1000000000 : 0)) return false;
    if (s_last[i] >= s_kept[i] && s_last[i] - s_kept[i] < 3600ULL * 1000000000) return true;
    counter_t c[LUMEN_MAX_PAIRS] = {0};
    for (int k = 0; k < s_n; k++) {
        memcpy(c[k].id, s_pairs[k].id, 4);
        c[k].last = s_kept[k] = s_last[k];
    }
    nvs_handle_t h;
    if (nvs_open("lumen", NVS_READWRITE, &h) != ESP_OK) return true;
    if (nvs_set_blob(h, "counters", c, sizeof(c)) == ESP_OK) nvs_commit(h);
    nvs_close(h);
    return true;
}

void pair_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    nvs_handle_t h;
    if (nvs_open("lumen", NVS_READONLY, &h) != ESP_OK) return;
    size_t sz = sizeof(s_pairs);
    if (nvs_get_blob(h, "pairs", s_pairs, &sz) == ESP_OK && sz % sizeof(pair_t) == 0)
        s_n = (int)(sz / sizeof(pair_t));
    static app_t old[LUMEN_MAX_PAIRS];
    sz = sizeof(old);
    if (nvs_get_blob(h, "apps", old, &sz) != ESP_OK || sz != sizeof(old)) memset(old, 0, sizeof(old));
    for (int i = 0; i < s_n; i++)
        for (int k = 0; k < LUMEN_MAX_PAIRS; k++)
            if (old[k].ver[0] && memcmp(old[k].id, s_pairs[i].id, 4) == 0) s_apps[i] = old[k];
    counter_t c[LUMEN_MAX_PAIRS];
    sz = sizeof(c);
    if (nvs_get_blob(h, "counters", c, &sz) != ESP_OK || sz != sizeof(c)) memset(c, 0, sizeof(c));
    for (int i = 0; i < s_n; i++)
        for (int k = 0; k < LUMEN_MAX_PAIRS; k++)
            if (c[k].last && memcmp(c[k].id, s_pairs[i].id, 4) == 0) s_last[i] = s_kept[i] = c[k].last;
    nvs_close(h);
    ESP_LOGI(TAG, "%d paired computer(s)", s_n);
}

bool pair_new(char code[LUMEN_PAIR_CODE])
{
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   // no 0/O/1/I
    char plain[12];
    uint8_t rnd[12], okm[68];
    esp_fill_random(rnd, sizeof(rnd));
    int k = 0;
    for (int i = 0; i < 12; i++) {
        plain[i] = alphabet[rnd[i] % 32];
        if (i && i % 4 == 0) code[k++] = '-';
        code[k++] = plain[i];
    }
    code[k] = '\0';
    // 60 random bits plus the rounds: out of reach even for who records the traffic
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const uint8_t *)plain, sizeof(plain),
                                      (const uint8_t *)KDF_SALT, strlen(KDF_SALT), KDF_ROUNDS,
                                      sizeof(okm), okm) != 0) return false;
    bool ok = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_n < LUMEN_MAX_PAIRS) {
        memcpy(s_pending.id, okm, 4);
        memcpy(s_pending.key_c, okm + 4, 32);
        memcpy(s_pending.key_s, okm + 36, 32);
        s_pending_until = esp_timer_get_time() + PENDING_US;
        ok = true;
    }
    xSemaphoreGive(s_lock);
    memset(okm, 0, sizeof(okm));
    return ok;
}

int pair_list(pair_info_t *out, int max)
{
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    int n = s_n < max ? s_n : max;
    for (int i = 0; i < n; i++) {
        memcpy(out[i].id, s_pairs[i].id, 4);
        out[i].created = s_pairs[i].created;
        strcpy(out[i].ver, s_apps[i].ver);
        strcpy(out[i].name, s_apps[i].name);
        out[i].seen_s = s_seen[i] ? (int32_t)((now - s_seen[i]) / 1000000) : -1;
    }
    xSemaphoreGive(s_lock);
    return n;
}

bool pair_remove(const uint8_t id[4])
{
    bool ok = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < s_n; i++) {
        if (memcmp(s_pairs[i].id, id, 4)) continue;
        s_n--;
        memmove(&s_pairs[i], &s_pairs[i + 1], sizeof(pair_t) * (size_t)(s_n - i));
        memmove(&s_seen[i], &s_seen[i + 1], sizeof(s_seen[0]) * (size_t)(s_n - i));
        memmove(&s_last[i], &s_last[i + 1], sizeof(s_last[0]) * (size_t)(s_n - i));
        memmove(&s_kept[i], &s_kept[i + 1], sizeof(s_kept[0]) * (size_t)(s_n - i));
        memmove(&s_apps[i], &s_apps[i + 1], sizeof(app_t) * (size_t)(s_n - i));
        memset(&s_apps[s_n], 0, sizeof(app_t));
        s_seen[s_n] = 0;
        s_last[s_n] = s_kept[s_n] = 0;
        ok = save() == ESP_OK;
        break;
    }
    xSemaphoreGive(s_lock);
    return ok;
}

esp_err_t pair_reset(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("lumen", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    nvs_erase_key(h, "pairs");
    nvs_erase_key(h, "apps");
    nvs_erase_key(h, "counters");
    err = nvs_commit(h);
    nvs_close(h);
    return err;
}

void pair_note_app(const seal_t *from, const uint8_t *s, size_t len)
{
    if (!from->fresh) return;
    app_t a = {0};
    if (!lumen_app_parse(s, len, a.ver, a.name)) return;
    memcpy(a.id, from->id, 4);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < s_n; i++) {
        if (memcmp(s_pairs[i].id, from->id, 4)) continue;
        if (memcmp(&s_apps[i], &a, sizeof(a))) {   // written only when it changes
            if (has_counter(&a) && !has_counter(&s_apps[i])) advance(i, from->nonce);   // app just updated
            s_apps[i] = a;
            save_apps();
        }
        break;
    }
    xSemaphoreGive(s_lock);
}

static bool gcm(bool seal, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag)
{
    mbedtls_gcm_context c;
    mbedtls_gcm_init(&c);
    int r = mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (r == 0)
        r = seal ? mbedtls_gcm_crypt_and_tag(&c, MBEDTLS_GCM_ENCRYPT, len, nonce, 12, aad, aad_len, in, out, 16, tag)
                 : mbedtls_gcm_auth_decrypt(&c, len, nonce, 12, aad, aad_len, tag, 16, in, out);
    mbedtls_gcm_free(&c);
    return r == 0;
}

size_t pair_open(const uint8_t *in, size_t len, uint8_t *out, size_t out_size, seal_t *s)
{
    if (len <= LUMEN_SEAL_EXTRA || len - LUMEN_SEAL_EXTRA > out_size || memcmp(in, "LMN1", 4)) return 0;
    size_t n = len - LUMEN_SEAL_EXTRA;
    uint8_t tag[16];
    memcpy(tag, in + 20 + n, 16);

    pair_t p;
    int at = -1;
    bool pending = false;
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < s_n && at < 0; i++)
        if (memcmp(s_pairs[i].id, in + 4, 4) == 0) { p = s_pairs[i]; at = i; }
    if (at < 0 && s_pending_until > now && memcmp(s_pending.id, in + 4, 4) == 0) { p = s_pending; pending = true; }
    xSemaphoreGive(s_lock);
    if (at < 0 && !pending) return 0;
    if (!gcm(false, p.key_c, in + 8, in, 20, in + 20, n, out, tag)) return 0;

    memcpy(s->id, p.id, 4);
    memcpy(s->nonce, in + 8, 12);
    memcpy(s->key, p.key_s, 32);

    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (pending && s_pending_until && s_n < LUMEN_MAX_PAIRS) {   // first message: the code was typed right
        time_t t = time(NULL);
        p.created = t > 1700000000 ? (int64_t)t : 0;
        s_pairs[s_n] = p;
        at = s_n++;
        s_pending_until = 0;
        memset(&s_pending, 0, sizeof(s_pending));
        ESP_LOGI(TAG, "computer paired: %s", save() == ESP_OK ? "saved" : "NOT saved");
    }
    s->fresh = false;
    if (at >= 0 && at < s_n && memcmp(s_pairs[at].id, p.id, 4) == 0) {
        s->fresh = !has_counter(&s_apps[at]) || advance(at, s->nonce);
        if (s->fresh) s_seen[at] = now;
    }
    xSemaphoreGive(s_lock);
    return n;
}

size_t pair_seal(const seal_t *s, const uint8_t *in, size_t len, uint8_t *out, size_t out_size)
{
    if (len + 32 > out_size) return 0;
    uint8_t aad[20];
    memcpy(aad, "LMN2", 4);
    memcpy(aad + 4, s->id, 4);
    memcpy(aad + 8, s->nonce, 12);
    memcpy(out, "LMN2", 4);
    esp_fill_random(out + 4, 12);
    return gcm(true, s->key, out + 4, aad, sizeof(aad), in, len, out + 16, out + 16 + len) ? len + 32 : 0;
}
