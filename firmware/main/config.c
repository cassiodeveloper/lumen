// SPDX-License-Identifier: GPL-3.0-or-later
// Persistent settings (NVS), PIN and recovery code.
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/sha256.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "lumen.h"

static const char *TAG = "config";
static const char *NS = "lumen";
#define CFG_VERSION 2   // bumped in 0.1.1: list order changed

lumen_config_t g_cfg;

// Upstreams must themselves filter adult content. Anything else is refused,
// so changing the DNS in the panel can never open a hole. Only resolvers whose
// encrypted endpoint answers on the same fixed address are here.
static const resolver_t RESOLVERS[] = {
    {"1.1.1.3", "family.cloudflare-dns.com", "/dns-query"},
    {"1.0.0.3", "family.cloudflare-dns.com", "/dns-query"},
    {"185.228.168.168", "doh.cleanbrowsing.org", "/doh/family-filter/"},
    {"185.228.169.168", "doh.cleanbrowsing.org", "/doh/family-filter/"},
    {"185.228.168.10", "doh.cleanbrowsing.org", "/doh/adult-filter/"},
    {"185.228.169.11", "doh.cleanbrowsing.org", "/doh/adult-filter/"},
    {"94.140.14.15", "family.adguard-dns.com", "/dns-query"},
    {"94.140.15.16", "family.adguard-dns.com", "/dns-query"},
};

const resolver_t *config_resolver(const char *ip)
{
    for (size_t i = 0; i < sizeof(RESOLVERS) / sizeof(RESOLVERS[0]); i++)
        if (strcmp(ip, RESOLVERS[i].ip) == 0) return &RESOLVERS[i];
    return NULL;
}

bool config_is_family_resolver(const char *ip) { return config_resolver(ip) != NULL; }

// Zero tolerance: protections that can never be switched off, whatever is
// stored in NVS or sent to the API.
void config_enforce(lumen_config_t *c)
{
    lumen_config_t def;
    config_defaults(&def);
    c->safesearch = true;
    c->block_bypass = true;
    memcpy(c->list_url, def.list_url, sizeof(def.list_url));
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) c->list_on[i] = true;
    int ok = 0;
    for (int i = 0; i < LUMEN_MAX_UPSTREAMS; i++) {
        if (c->upstream[i][0] && !config_is_family_resolver(c->upstream[i])) c->upstream[i][0] = '\0';
        if (c->upstream[i][0]) ok++;
    }
    if (!ok) memcpy(c->upstream, def.upstream, sizeof(def.upstream));
}

// HaGeZi's lists: his GitHub account has been suspended more than once (all of it
// answers 404), so they come from his GitLab. The reserve is his other official
// mirror, which asks for at most one request an hour.
#define HAGEZI_MAIN    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/"
#define HAGEZI_RESERVE "https://hagezi-mirror.dnsbunker.org/wildcard/"
#define HAGEZI_BYPASS  "doh-vpn-proxy-bypass-onlydomains.txt"
#define HAGEZI_NSFW    "nsfw-onlydomains.txt"

const char *config_list_reserve(int i)
{
    return i == 0 ? HAGEZI_RESERVE HAGEZI_BYPASS : i == 2 ? HAGEZI_RESERVE HAGEZI_NSFW : NULL;
}

void config_defaults(lumen_config_t *c)
{
    memset(c, 0, sizeof(*c));
    // Cloudflare for Families (malware + adult), CleanBrowsing Family, Cloudflare 1.0.0.3
    strcpy(c->upstream[0], "1.1.1.3");
    strcpy(c->upstream[1], "185.228.168.168");
    strcpy(c->upstream[2], "1.0.0.3");
    c->safesearch = true;
    c->block_bypass = true;
    c->update_hours = 24;
    // Order matters: if the hash table fills up, the lists at the end lose
    // entries first. Small, critical lists go first, the biggest one last.
    strcpy(c->list_url[0], HAGEZI_MAIN HAGEZI_BYPASS);
    strcpy(c->list_url[1],
           "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts");
    strcpy(c->list_url[2], HAGEZI_MAIN HAGEZI_NSFW);
    strcpy(c->list_url[3], "https://nsfw.oisd.nl/domainswild");
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) c->list_on[i] = true;
}

void config_load(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    config_defaults(&g_cfg);
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        ESP_LOGI(TAG, "no saved config, using defaults");
        return;
    }
    uint8_t ver = 0;
    size_t sz = sizeof(g_cfg);
    lumen_config_t tmp;
    if (nvs_get_u8(h, "cfg_ver", &ver) == ESP_OK && ver == CFG_VERSION &&
        nvs_get_blob(h, "cfg", &tmp, &sz) == ESP_OK && sz == sizeof(tmp)) {
        g_cfg = tmp;
        ESP_LOGI(TAG, "config loaded");
    }
    uint8_t cat = 0;
    nvs_get_u8(h, "catholic", &cat);
    g_catholic = cat;
    uint8_t wiz = 0;
    nvs_get_u8(h, "wizard", &wiz);
    g_wizard = wiz;
    nvs_close(h);
    config_enforce(&g_cfg);
}

bool g_catholic, g_wizard;

// Flags live in their own NVS keys so the config blob keeps its size.
static esp_err_t set_flag(const char *key, bool *flag, bool on)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, key, on);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err == ESP_OK) *flag = on;
    return err;
}

esp_err_t profile_set_catholic(bool on) { return set_flag("catholic", &g_catholic, on); }
esp_err_t wizard_set(bool on) { return set_flag("wizard", &g_wizard, on); }

esp_err_t config_save(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, "cfg", &g_cfg, sizeof(g_cfg));
    if (err == ESP_OK) err = nvs_set_u8(h, "cfg_ver", CFG_VERSION);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

// ----------------------------------------------------------------- auth --

static uint8_t s_salt[16];
static uint8_t s_pin_hash[32], s_rec_hash[32];
static bool s_claimed;
// Wrong tries in a row. Kept in flash and counted before each check, so pulling
// the plug (or crashing the device) never gives anybody a fresh set of tries.
static uint8_t s_fails;
static int64_t s_locked_until_us;

static esp_err_t save_fails(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_u8(h, "fails", s_fails);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static void start_wait(void)
{
    s_locked_until_us = esp_timer_get_time() + (int64_t)LUMEN_PIN_WAIT * 1000000;
}

static void hash_secret(const char *secret, uint8_t out[32])
{
    // salted SHA-256, iterated to slow down offline guessing of a dumped flash
    uint8_t buf[32];
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    mbedtls_sha256_update(&c, s_salt, sizeof(s_salt));
    mbedtls_sha256_update(&c, (const uint8_t *)secret, strlen(secret));
    mbedtls_sha256_finish(&c, buf);
    for (int i = 0; i < 2000; i++) {
        mbedtls_sha256_starts(&c, 0);
        mbedtls_sha256_update(&c, s_salt, sizeof(s_salt));
        mbedtls_sha256_update(&c, buf, sizeof(buf));
        mbedtls_sha256_finish(&c, buf);
    }
    mbedtls_sha256_free(&c);
    memcpy(out, buf, 32);
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

static esp_err_t store_auth(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, "salt", s_salt, sizeof(s_salt));
    if (err == ESP_OK) err = nvs_set_blob(h, "pin", s_pin_hash, sizeof(s_pin_hash));
    if (err == ESP_OK) err = nvs_set_blob(h, "rec", s_rec_hash, sizeof(s_rec_hash));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

void auth_init(void)
{
    nvs_handle_t h;
    size_t a = sizeof(s_salt), b = sizeof(s_pin_hash), c = sizeof(s_rec_hash);
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        s_claimed = nvs_get_blob(h, "salt", s_salt, &a) == ESP_OK &&
               nvs_get_blob(h, "pin", s_pin_hash, &b) == ESP_OK &&
               nvs_get_blob(h, "rec", s_rec_hash, &c) == ESP_OK;
        nvs_get_u8(h, "fails", &s_fails);
        nvs_close(h);
    }
    if (s_fails >= LUMEN_PIN_TRIES) start_wait();
    if (s_claimed) return;

    ESP_LOGW(TAG, "new device: open http://lumen.local to create the PIN");
}

bool auth_claimed(void) { return s_claimed; }

uint32_t auth_setup_left(void)
{
    int64_t up = esp_timer_get_time() / 1000000;
    return s_claimed || up >= LUMEN_SETUP_WINDOW ? 0 : (uint32_t)(LUMEN_SETUP_WINDOW - up);
}

static void make_recovery(char rec[LUMEN_REC_LEN], uint8_t hash[32])
{
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";  // no 0/O/1/I
    char plain[13];
    int k = 0;
    for (int i = 0; i < 12; i++) {
        plain[i] = alphabet[esp_random() % 32];
        if (i && i % 4 == 0) rec[k++] = '-';
        rec[k++] = plain[i];
    }
    rec[k] = plain[12] = '\0';
    hash_secret(plain, hash);
}

esp_err_t auth_claim(const char *pin, char rec[LUMEN_REC_LEN])
{
    if (!auth_setup_left()) return ESP_ERR_INVALID_STATE;
    if (!auth_pin_valid(pin)) return ESP_ERR_INVALID_ARG;
    esp_fill_random(s_salt, sizeof(s_salt));
    hash_secret(pin, s_pin_hash);
    make_recovery(rec, s_rec_hash);
    esp_err_t err = wizard_set(true);
    if (err == ESP_OK) err = store_auth();
    s_claimed = err == ESP_OK;
    return err;
}

esp_err_t auth_new_recovery(char rec[LUMEN_REC_LEN])
{
    uint8_t old[32];
    memcpy(old, s_rec_hash, 32);
    make_recovery(rec, s_rec_hash);
    esp_err_t err = store_auth();
    if (err != ESP_OK) memcpy(s_rec_hash, old, 32);
    return err;
}

uint32_t auth_lockout_left(void)
{
    int64_t now = esp_timer_get_time();
    return now < s_locked_until_us ? (uint32_t)((s_locked_until_us - now) / 1000000) + 1 : 0;
}

static bool check(const char *secret, const uint8_t ref[32])
{
    if (!s_claimed || auth_lockout_left()) return false;
    if (s_fails >= LUMEN_PIN_TRIES) s_fails = 0;   // the wait is over
    s_fails++;
    if (save_fails() != ESP_OK) return false;      // cannot count: do not guess
    uint8_t h[32];
    hash_secret(secret, h);
    if (ct_equal(h, ref, 32)) {
        s_fails = 0;
        save_fails();
        return true;
    }
    if (s_fails >= LUMEN_PIN_TRIES) start_wait();
    return false;
}

bool auth_check_pin(const char *pin) { return check(pin, s_pin_hash); }

bool auth_check_recovery(const char *code)
{
    char norm[20];
    size_t n = 0;
    for (const char *p = code; *p && n < sizeof(norm) - 1; p++) {
        char ch = *p;
        if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
        if (ch == ' ' || ch == '-') continue;
        norm[n++] = ch;
    }
    norm[n] = '\0';
    return check(norm, s_rec_hash);
}

esp_err_t auth_reset(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    nvs_erase_key(h, "salt");
    nvs_erase_key(h, "pin");
    nvs_erase_key(h, "rec");
    nvs_erase_key(h, "fails");
    err = nvs_commit(h);
    nvs_close(h);
    return err;
}

bool auth_pin_valid(const char *pin)
{
    size_t n = strlen(pin);
    if (n < LUMEN_PIN_MIN || n > LUMEN_PIN_MAX) return false;
    for (size_t i = 0; i < n; i++) if (pin[i] < '0' || pin[i] > '9') return false;
    return true;
}

esp_err_t auth_set_pin(const char *pin)
{
    if (!auth_pin_valid(pin)) return ESP_ERR_INVALID_ARG;
    uint8_t old[32];
    memcpy(old, s_pin_hash, 32);
    hash_secret(pin, s_pin_hash);
    esp_err_t err = store_auth();
    if (err != ESP_OK) memcpy(s_pin_hash, old, 32);
    return err;
}

// ------------------------------------------------------------ user lists --

esp_err_t userlist_load(bool allow, char *buf, size_t size)
{
    buf[0] = '\0';
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READONLY, &h);
    if (err != ESP_OK) return err;
    size_t sz = size;
    err = nvs_get_str(h, allow ? "allow" : "deny", buf, &sz);
    nvs_close(h);
    if (err != ESP_OK) buf[0] = '\0';
    return err;
}

esp_err_t userlist_save(bool allow, const char *text)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_str(h, allow ? "allow" : "deny", text);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}
