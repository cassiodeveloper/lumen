// SPDX-License-Identifier: GPL-3.0-or-later
// Shared declarations for the LUMEN DNS firmware.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_netif.h"
#include "lumen_core.h"

#define LUMEN_MAX_UPSTREAMS 3
#define LUMEN_MAX_LISTS     4
#define LUMEN_URL_LEN       200

// Ceiling for the public blocklist, in 64-bit hashes (8 bytes each).
// 760k hashes = 6.1 MB of the 8 MB PSRAM (and fits the 6 MB flash partition).
// HaGeZi NSFW + OISD NSFW alone are ~640k unique domains (Dec 2026).
#define LUMEN_MAX_HASHES    760000
// User allow/deny lists (kept in internal RAM).
#define LUMEN_MAX_USER      512

typedef struct {
    char upstream[LUMEN_MAX_UPSTREAMS][16];  // IPv4 strings, "" = unused
    bool safesearch;
    bool block_bypass;
    uint16_t update_hours;
    char list_url[LUMEN_MAX_LISTS][LUMEN_URL_LEN];
    bool list_on[LUMEN_MAX_LISTS];
    bool static_ip;
    char ip[16], gw[16], mask[16];
} lumen_config_t;

extern lumen_config_t g_cfg;

// Profile (panel "Perfil"). Paired computers read it over the sealed channel.
extern bool g_catholic;
// The wizard was started and not finished. Devices set up before 0.1.13 never
// have it on, so an update does not send anybody back to the wizard.
extern bool g_wizard;
esp_err_t wizard_set(bool on);
esp_err_t profile_set_catholic(bool on);

// ------------------------------------------------------------- config.c --
void config_load(void);
esp_err_t config_save(void);
void config_defaults(lumen_config_t *c);
void config_enforce(lumen_config_t *c);
// Second address of public list i, NULL if it has none.
const char *config_list_reserve(int i);
bool config_is_family_resolver(const char *ip);
// Encrypted side (DNS over HTTPS) of a family resolver, NULL if unknown.
typedef struct {
    const char *ip, *host, *path;
} resolver_t;
const resolver_t *config_resolver(const char *ip);
// PIN / recovery code. A new device has neither: whoever opens the panel first
// creates the PIN in the setup wizard. That is only possible for a while after
// power on, so being able to touch the device is what makes somebody its owner.
#define LUMEN_SETUP_WINDOW (30 * 60)   // seconds
#define LUMEN_PIN_MIN   6
#define LUMEN_PIN_MAX   12
#define LUMEN_PIN_TRIES 3          // wrong tries in a row before the wait
#define LUMEN_PIN_WAIT  (5 * 60)   // seconds; survives a restart
void auth_init(void);
bool auth_claimed(void);                // somebody already created the PIN
uint32_t auth_setup_left(void);         // seconds left to create it, 0 = too late
#define LUMEN_REC_LEN 15                // "XXXX-XXXX-XXXX" + NUL
esp_err_t auth_claim(const char *pin, char rec[LUMEN_REC_LEN]);
esp_err_t auth_new_recovery(char rec[LUMEN_REC_LEN]);   // the old code stops working
bool auth_pin_valid(const char *pin);   // digits only, right length
bool auth_check_pin(const char *pin);
bool auth_check_recovery(const char *code);
esp_err_t auth_set_pin(const char *pin);
// Forgets PIN and recovery code; the wizard opens again on the next boot.
esp_err_t auth_reset(void);
// Seconds left on the brute-force lockout (0 = can try now).
uint32_t auth_lockout_left(void);

// User lists are stored as newline separated text in NVS.
esp_err_t userlist_load(bool allow, char *buf, size_t size);
esp_err_t userlist_save(bool allow, const char *text);

// ---------------------------------------------------------- blocklist.c --
typedef struct {
    uint32_t hashes;           // active public list size
    int64_t last_update;       // unix time, 0 = never
    bool updating;
    char last_error[96];
    uint32_t list_count[LUMEN_MAX_LISTS];
    uint32_t list_prev[LUMEN_MAX_LISTS];   // size before the last update, 0 = unknown
    bool list_ok[LUMEN_MAX_LISTS];         // false = failed in the last update
    bool kept;                 // last update was incomplete, nothing from the previous list was dropped
} blocklist_info_t;

void blocklist_init(void);                 // loads the saved list from flash
lumen_decision_t blocklist_decide(const char *name, size_t len);
void blocklist_request_update(void);       // async
void blocklist_get_info(blocklist_info_t *out);
esp_err_t blocklist_reload_user(void);     // re-read allow/deny from NVS
void blocklist_start_updater(void);

// --------------------------------------------------------- dns_server.c --
typedef struct {
    uint32_t queries, blocked, bypass, safesearch, forwarded, local;
    uint32_t upstream_timeouts, servfail, dropped;
    uint32_t others;       // questions that came from other devices, not from ourselves
} dns_stats_t;

void dns_server_start(void);
void dns_get_stats(dns_stats_t *out);
// Copies up to `max` recent blocked domains, newest first. `by_user` (may be
// NULL) tells which ones came from the family's own deny list. Returns count.
int dns_recent_blocked(char (*out)[64], bool *by_user, int max);

// --------------------------------------------------------------- doh.c --
// One keep-alive HTTPS connection to the family resolvers (RFC 8484). Each
// task owns its own. Nothing ever leaves in clear text. If every family resolver
// stays silent, plain resolvers answer in their place (last resort, see doh.c).
typedef struct doh doh_t;
doh_t *doh_new(void);
void doh_start(void);
// Asks the configured resolvers in order. Returns the answer length, 0 if none.
// `may_open`: this question may go to the last resort.
size_t doh_ask(doh_t *h, const uint8_t *q, size_t len, uint8_t *ans, size_t ans_size, bool may_open);
bool doh_fallback(void);   // the last resort is in use now

// -------------------------------------------------------------- pair.c --
// Paired computers talk to us over UDP LUMEN_SEAL_PORT with every message
// sealed (AES-256-GCM) by a key born from the code shown in the panel. An
// impostor on another network cannot read the questions nor forge an answer.
#define LUMEN_SEAL_PORT  5453
#define LUMEN_MAX_PAIRS  8
#define LUMEN_PAIR_CODE  15          // "XXXX-XXXX-XXXX" + NUL
#define LUMEN_SEAL_EXTRA 36          // bytes added to a question
typedef struct {
    uint8_t id[4];
    uint8_t nonce[12];
    uint8_t key[32];
    bool fresh;                      // false = answer it, but it may be a repeated packet: count nothing
} seal_t;
typedef struct {
    uint8_t id[4];
    int64_t created;                 // unix time, 0 = clock was not set
    int32_t seen_s;                  // seconds since last heard, -1 = not since boot
    char ver[LUMEN_APP_VER];         // of the app, "" = older than 0.1.7
    char name[LUMEN_APP_NAME];       // of the computer
} pair_info_t;
void pair_init(void);
bool pair_new(char code[LUMEN_PAIR_CODE]);        // valid for 10 minutes; false = full
int pair_list(pair_info_t *out, int max);
// The app told its version and the computer's name (sealed channel only).
void pair_note_app(const seal_t *from, const uint8_t *s, size_t len);
bool pair_remove(const uint8_t id[4]);
esp_err_t pair_reset(void);          // forgets every computer; takes effect after a reboot
// Opens a sealed question. Returns its length (0 = not from a paired computer).
size_t pair_open(const uint8_t *in, size_t len, uint8_t *out, size_t out_size, seal_t *s);
size_t pair_seal(const seal_t *s, const uint8_t *in, size_t len, uint8_t *out, size_t out_size);

// ------------------------------------------------------------ net_eth.c --
esp_err_t net_eth_start(void);
bool net_wait_ip(uint32_t timeout_ms);
esp_netif_t *net_netif(void);
bool net_link_up(void);   // cable plugged and link negotiated
void net_route(char gw[16], char mask[16]);   // in use now, "" if none
uint32_t net_ipv4(void);   // network byte order, 0 if none

// ---------------------------------------------------------------- led.c --
typedef enum { LED_OVERRIDE_NONE = 0, LED_OVERRIDE_PIN_RESET, LED_OVERRIDE_FW_UPDATE } led_override_t;
void led_start(void);
void led_set_override(led_override_t o);

// ------------------------------------------------------------- web_ui.c --
void web_ui_start(void);

// --- firmware updates (fw_update.c) ---------------------------------------
// Public releases: one per version, firmware and Windows app together. The board takes "*-app-ota.bin".
#define LUMEN_GITHUB_REPO "cassiodeveloper/lumen"
typedef enum { FW_IDLE = 0, FW_CHECKING, FW_UPDATING, FW_ERROR } fw_state_t;
typedef struct {
    fw_state_t state;
    bool available;
    char latest[24];
    char error[64];
} fw_info_t;
void fw_start(void);
void fw_request_check(void);   // throttled, async
bool fw_request_update(void);  // false if nothing newer is known
void fw_get_info(fw_info_t *out);
