// SPDX-License-Identifier: GPL-3.0-or-later
// Local web panel at http://lumen.local (PIN protected).
#include <stdio.h>
#include <string.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/ip4_addr.h"

#include "lumen.h"

static const char *TAG = "web";

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[] asm("_binary_index_html_end");
extern const char celular_html_start[] asm("_binary_celular_html_start");
extern const char celular_html_end[] asm("_binary_celular_html_end");
extern const char qr_js_start[] asm("_binary_qr_min_js_start");
extern const char qr_js_end[] asm("_binary_qr_min_js_end");
extern const uint8_t mobileconfig_start[] asm("_binary_lumen_mobileconfig_start");
extern const uint8_t mobileconfig_end[] asm("_binary_lumen_mobileconfig_end");

#define MAX_SESSIONS 4
#define SESSION_US   (30LL * 60 * 1000000)
#define BODY_MAX     (10 * 1024)
#define LOGIN_MAX    256
#define JSON_DEPTH   6      // ours never pass 3; the parser is recursive

typedef struct {
    char token[33];
    int64_t expires;
} session_t;
static session_t s_sessions[MAX_SESSIONS];

// ---------------------------------------------------------------- helpers --

static void new_session(char out[33])
{
    uint8_t r[16];
    esp_fill_random(r, sizeof(r));
    for (int i = 0; i < 16; i++) sprintf(out + i * 2, "%02x", r[i]);
    int slot = 0;
    for (int i = 1; i < MAX_SESSIONS; i++)
        if (s_sessions[i].expires < s_sessions[slot].expires) slot = i;
    strcpy(s_sessions[slot].token, out);
    s_sessions[slot].expires = esp_timer_get_time() + SESSION_US;
}

static session_t *session_of(httpd_req_t *req)
{
    char tok[40];
    size_t n = sizeof(tok);
    if (httpd_req_get_cookie_val(req, "lumen_s", tok, &n) != ESP_OK) return NULL;
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (s_sessions[i].expires > now && strcmp(s_sessions[i].token, tok) == 0) {
            s_sessions[i].expires = now + SESSION_US;   // sliding expiry
            return &s_sessions[i];
        }
    }
    return NULL;
}

static bool authed(httpd_req_t *req) { return session_of(req) != NULL; }

// `cookie` must live until the answer is sent.
static void open_session(httpd_req_t *req, char *cookie, size_t size)
{
    char tok[33];
    new_session(tok);
    snprintf(cookie, size, "lumen_s=%s; Path=/; HttpOnly; SameSite=Strict", tok);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
}

// A new PIN throws everybody else out.
static void end_sessions(const session_t *except)
{
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (&s_sessions[i] != except) memset(&s_sessions[i], 0, sizeof(s_sessions[i]));
}

// POSTs must carry X-Lumen: 1. Browsers will not send a custom header
// cross-origin without a CORS preflight we never approve (CSRF guard).
static bool csrf_ok(httpd_req_t *req)
{
    char v[4];
    return httpd_req_get_hdr_value_str(req, "X-Lumen", v, sizeof(v)) == ESP_OK && v[0] == '1';
}

static esp_err_t send_json(httpd_req_t *req, cJSON *j)
{
    char *s = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t r = httpd_resp_sendstr(req, s ? s : "{}");
    cJSON_free(s);
    return r;
}

static esp_err_t send_err(httpd_req_t *req, const char *status, const char *msg)
{
    httpd_resp_set_status(req, status);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "error", msg);
    return send_json(req, j);
}

static cJSON *read_json(httpd_req_t *req, size_t max)
{
    if (req->content_len <= 0 || req->content_len > max) return NULL;
    char *buf = malloc(req->content_len + 1);
    if (!buf) return NULL;
    int got = 0;
    while (got < (int)req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r <= 0) { free(buf); return NULL; }
        got += r;
    }
    buf[got] = '\0';
    cJSON *j = lumen_json_shallow(buf, (size_t)got, JSON_DEPTH) ? cJSON_Parse(buf) : NULL;
    free(buf);
    return j;
}

#define REQUIRE_AUTH(req)                                                        \
    do {                                                                         \
        if (!authed(req)) return send_err(req, "401 Unauthorized", "login");     \
    } while (0)
#define REQUIRE_POST(req)                                                        \
    do {                                                                         \
        REQUIRE_AUTH(req);                                                       \
        if (!csrf_ok(req)) return send_err(req, "403 Forbidden", "csrf");        \
    } while (0)

// --------------------------------------------------------------- handlers --

static esp_err_t h_index(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, index_html_start, index_html_end - index_html_start - 1);
}

// Public phone setup page (no PIN): it can only switch protection on.
static esp_err_t h_celular(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, celular_html_start, celular_html_end - celular_html_start - 1);
}

static esp_err_t h_mobileconfig(httpd_req_t *req)
{
    httpd_resp_set_type(req, "application/x-apple-aspen-config");
    return httpd_resp_send(req, (const char *)mobileconfig_start, mobileconfig_end - mobileconfig_start);
}

static esp_err_t h_qr(httpd_req_t *req)
{
    httpd_resp_set_type(req, "application/javascript");
    httpd_resp_set_hdr(req, "Cache-Control", "max-age=86400");
    return httpd_resp_send(req, qr_js_start, qr_js_end - qr_js_start - 1);
}

static esp_err_t h_status(httpd_req_t *req)
{
    if (!authed(req)) {   // the lock screen needs only this
        cJSON *l = cJSON_CreateObject();
        cJSON_AddStringToObject(l, "version", esp_app_get_description()->version);
        cJSON_AddBoolToObject(l, "authed", false);
        cJSON_AddNumberToObject(l, "lockout", auth_lockout_left());
        if (!auth_claimed()) cJSON_AddNumberToObject(l, "setup", auth_setup_left());   // new device
        return send_json(req, l);
    }
    blocklist_info_t bi;
    blocklist_get_info(&bi);
    dns_stats_t st;
    dns_get_stats(&st);
    uint32_t ip = net_ipv4();
    char ipstr[16];
    snprintf(ipstr, sizeof(ipstr), IPSTR, IP2STR((ip4_addr_t *)&ip));

    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "version", esp_app_get_description()->version);
    cJSON_AddStringToObject(j, "ip", ipstr);
    cJSON_AddNumberToObject(j, "uptime", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddBoolToObject(j, "authed", true);
    cJSON_AddBoolToObject(j, "wizard", g_wizard);
    cJSON_AddNumberToObject(j, "lockout", auth_lockout_left());
    cJSON_AddNumberToObject(j, "hashes", bi.hashes);
    cJSON_AddNumberToObject(j, "last_update", (double)bi.last_update);
    cJSON_AddBoolToObject(j, "updating", bi.updating);
    cJSON_AddStringToObject(j, "error", bi.last_error);
    cJSON_AddBoolToObject(j, "kept", bi.kept);
    cJSON_AddBoolToObject(j, "safesearch", g_cfg.safesearch);
    cJSON_AddBoolToObject(j, "block_bypass", g_cfg.block_bypass);
    cJSON_AddStringToObject(j, "upstream", g_cfg.upstream[0]);
    cJSON_AddBoolToObject(j, "fallback", doh_fallback());
    fw_info_t fw;
    fw_get_info(&fw);
    cJSON *f = cJSON_AddObjectToObject(j, "fw");
    static const char *fw_states[] = {"idle", "checking", "updating", "error"};
    cJSON_AddStringToObject(f, "state", fw_states[fw.state]);
    cJSON_AddBoolToObject(f, "available", fw.available);
    cJSON_AddStringToObject(f, "latest", fw.latest);
    cJSON_AddStringToObject(f, "error", fw.error);
    cJSON *s = cJSON_AddObjectToObject(j, "stats");
    cJSON_AddNumberToObject(s, "queries", st.queries);
    cJSON_AddNumberToObject(s, "others", st.others);
    cJSON_AddNumberToObject(s, "blocked", st.blocked);
    cJSON_AddNumberToObject(s, "bypass", st.bypass);
    cJSON_AddNumberToObject(s, "safesearch", st.safesearch);
    cJSON_AddNumberToObject(s, "forwarded", st.forwarded);
    cJSON_AddNumberToObject(s, "timeouts", st.upstream_timeouts);
    cJSON_AddNumberToObject(s, "servfail", st.servfail);
    cJSON *lists = cJSON_AddArrayToObject(j, "lists");
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) {
        cJSON *l = cJSON_CreateObject();
        cJSON_AddStringToObject(l, "url", g_cfg.list_url[i]);
        cJSON_AddBoolToObject(l, "on", g_cfg.list_on[i]);
        cJSON_AddNumberToObject(l, "count", bi.list_count[i]);
        cJSON_AddNumberToObject(l, "prev", bi.list_prev[i]);
        cJSON_AddBoolToObject(l, "ok", bi.list_ok[i]);
        cJSON_AddItemToArray(lists, l);
    }
    return send_json(req, j);
}

static esp_err_t h_login(httpd_req_t *req)
{
    if (!csrf_ok(req)) return send_err(req, "403 Forbidden", "csrf");
    if (auth_lockout_left()) return send_err(req, "429 Too Many Requests", "bloqueado");
    cJSON *b = read_json(req, LOGIN_MAX);
    if (!b) return send_err(req, "400 Bad Request", "json");
    const cJSON *pin = cJSON_GetObjectItem(b, "pin");
    const cJSON *rec = cJSON_GetObjectItem(b, "recovery");
    const cJSON *np = cJSON_GetObjectItem(b, "newpin");
    const char *fresh = cJSON_IsString(np) ? np->valuestring : NULL;
    const char *status = NULL, *msg = NULL;
    if (fresh && !auth_pin_valid(fresh)) {      // before spending a try
        status = "400 Bad Request";
        msg = "PIN precisa ter 6 a 12 dígitos";
    } else if (cJSON_IsString(pin) && auth_check_pin(pin->valuestring)) {
        // PINs from before 0.1.12 could have 4 digits: right, but must be replaced
        if (!auth_pin_valid(pin->valuestring)) {
            if (!fresh) { status = "403 Forbidden"; msg = "pin_curto"; }
            else if (auth_set_pin(fresh) != ESP_OK) { status = "500 Internal Server Error"; msg = "nvs"; }
            else end_sessions(NULL);
        }
    } else if (!cJSON_IsString(pin) && cJSON_IsString(rec) && fresh && auth_check_recovery(rec->valuestring)) {
        if (auth_set_pin(fresh) != ESP_OK) { status = "500 Internal Server Error"; msg = "nvs"; }
        else end_sessions(NULL);
    } else {
        status = "403 Forbidden";
        msg = "PIN incorreto";
    }
    cJSON_Delete(b);
    if (status) return send_err(req, status, msg);

    char cookie[96];
    open_session(req, cookie, sizeof(cookie));
    cJSON *j = cJSON_CreateObject();
    cJSON_AddBoolToObject(j, "ok", true);
    return send_json(req, j);
}

// ---------------------------------------------------------- setup wizard --

// The first PIN. Works once, on a device nobody owns yet.
static esp_err_t h_setup(httpd_req_t *req)
{
    if (!csrf_ok(req)) return send_err(req, "403 Forbidden", "csrf");
    if (auth_claimed()) return send_err(req, "409 Conflict", "este LUMEN já tem dono");
    if (!auth_setup_left()) return send_err(req, "403 Forbidden", "tempo_esgotado");
    cJSON *b = read_json(req, LOGIN_MAX);
    const cJSON *p = b ? cJSON_GetObjectItem(b, "pin") : NULL;
    char rec[LUMEN_REC_LEN];
    esp_err_t err = cJSON_IsString(p) ? auth_claim(p->valuestring, rec) : ESP_ERR_INVALID_ARG;
    cJSON_Delete(b);
    if (err == ESP_ERR_INVALID_ARG) return send_err(req, "400 Bad Request", "PIN precisa ter 6 a 12 dígitos");
    if (err != ESP_OK) return send_err(req, "500 Internal Server Error", "nvs");
    end_sessions(NULL);
    char cookie[96];
    open_session(req, cookie, sizeof(cookie));
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "recovery", rec);
    return send_json(req, j);
}

static esp_err_t h_setup_done(httpd_req_t *req)
{
    REQUIRE_POST(req);
    if (wizard_set(false) != ESP_OK) return send_err(req, "500 Internal Server Error", "nvs");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// A new recovery code opens the panel for good: the PIN is asked again.
static esp_err_t h_recovery(httpd_req_t *req)
{
    REQUIRE_POST(req);
    if (auth_lockout_left()) return send_err(req, "429 Too Many Requests", "bloqueado");
    cJSON *b = read_json(req, LOGIN_MAX);
    const cJSON *p = b ? cJSON_GetObjectItem(b, "pin") : NULL;
    bool ok = cJSON_IsString(p) && auth_check_pin(p->valuestring);
    cJSON_Delete(b);
    if (!ok) return send_err(req, "403 Forbidden", "PIN incorreto");
    char rec[LUMEN_REC_LEN];
    if (auth_new_recovery(rec) != ESP_OK) return send_err(req, "500 Internal Server Error", "nvs");
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "recovery", rec);
    return send_json(req, j);
}

static esp_err_t h_logout(httpd_req_t *req)
{
    REQUIRE_POST(req);
    memset(session_of(req), 0, sizeof(session_t));
    httpd_resp_set_hdr(req, "Set-Cookie", "lumen_s=; Path=/; Max-Age=0");
    return httpd_resp_sendstr(req, "{}");
}

static esp_err_t h_recent(httpd_req_t *req)
{
    REQUIRE_AUTH(req);
    static char items[32][64];
    static bool user[32];
    int n = dns_recent_blocked(items, user, 32);
    cJSON *a = cJSON_CreateArray();
    for (int i = 0; i < n; i++) {
        // "u": blocked by the family's own deny list. Only those can be
        // released from the feed; adult/bypass list hits never get a button.
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "d", items[i]);
        cJSON_AddBoolToObject(o, "u", user[i]);
        cJSON_AddItemToArray(a, o);
    }
    return send_json(req, a);
}

static esp_err_t h_config_get(httpd_req_t *req)
{
    REQUIRE_AUTH(req);
    cJSON *j = cJSON_CreateObject();
    cJSON *up = cJSON_AddArrayToObject(j, "upstream");
    for (int i = 0; i < LUMEN_MAX_UPSTREAMS; i++) cJSON_AddItemToArray(up, cJSON_CreateString(g_cfg.upstream[i]));
    cJSON_AddBoolToObject(j, "safesearch", g_cfg.safesearch);
    cJSON_AddBoolToObject(j, "block_bypass", g_cfg.block_bypass);
    cJSON_AddNumberToObject(j, "update_hours", g_cfg.update_hours);
    cJSON_AddBoolToObject(j, "static_ip", g_cfg.static_ip);
    cJSON_AddBoolToObject(j, "catholic", g_catholic);
    cJSON_AddStringToObject(j, "ip", g_cfg.ip);
    cJSON_AddStringToObject(j, "gw", g_cfg.gw);
    cJSON_AddStringToObject(j, "mask", g_cfg.mask);
    char gw[16], mask[16];
    net_route(gw, mask);
    cJSON_AddStringToObject(j, "gw_now", gw);
    cJSON_AddStringToObject(j, "mask_now", mask);
    cJSON *lists = cJSON_AddArrayToObject(j, "lists");
    for (int i = 0; i < LUMEN_MAX_LISTS; i++) {
        cJSON *l = cJSON_CreateObject();
        cJSON_AddStringToObject(l, "url", g_cfg.list_url[i]);
        cJSON_AddBoolToObject(l, "on", g_cfg.list_on[i]);
        cJSON_AddItemToArray(lists, l);
    }
    char *text = malloc(4096);
    if (text) {
        userlist_load(true, text, 4096);
        cJSON_AddStringToObject(j, "allow", text);
        userlist_load(false, text, 4096);
        cJSON_AddStringToObject(j, "deny", text);
        free(text);
    }
    return send_json(req, j);
}

static esp_err_t h_config_post(httpd_req_t *req)
{
    REQUIRE_POST(req);
    cJSON *b = read_json(req, BODY_MAX);
    if (!b) return send_err(req, "400 Bad Request", "json");
    lumen_config_t c = g_cfg;

    const cJSON *up = cJSON_GetObjectItem(b, "upstream");
    if (cJSON_IsArray(up)) {
        for (int i = 0; i < LUMEN_MAX_UPSTREAMS; i++) {
            const cJSON *u = cJSON_GetArrayItem(up, i);
            const char *v = cJSON_IsString(u) ? u->valuestring : "";
            if (strlen(v) >= sizeof(c.upstream[i]) || (v[0] && !config_is_family_resolver(v))) {
                cJSON_Delete(b);
                return send_err(req, "400 Bad Request", "só servidores de filtro familiar");
            }
            strcpy(c.upstream[i], v);
        }
        if (!c.upstream[0][0]) {
            cJSON_Delete(b);
            return send_err(req, "400 Bad Request", "precisa de pelo menos um upstream");
        }
    }
    // safesearch, block_bypass and the public lists are not configurable
    // (zero tolerance); config_enforce() below would undo them anyway.
    const cJSON *v;
    if (cJSON_IsNumber(v = cJSON_GetObjectItem(b, "update_hours")) && v->valueint >= 1 && v->valueint <= 168)
        c.update_hours = (uint16_t)v->valueint;
    // Static address: applied on the next boot.
    if (cJSON_IsBool(v = cJSON_GetObjectItem(b, "static_ip"))) {
        bool on = cJSON_IsTrue(v);
        if (on) {
            const char *f[3] = {"ip", "gw", "mask"};
            char *dst[3] = {c.ip, c.gw, c.mask};
            for (int i = 0; i < 3; i++) {
                const cJSON *x = cJSON_GetObjectItem(b, f[i]);
                const char *s = cJSON_IsString(x) ? x->valuestring : "";
                if (!s[0] || strlen(s) > 15 || ipaddr_addr(s) == IPADDR_NONE) {
                    cJSON_Delete(b);
                    return send_err(req, "400 Bad Request", "IP, gateway ou máscara inválidos");
                }
                strcpy(dst[i], s);
            }
        }
        c.static_ip = on;
        // The gateway sees all the traffic of the device: an open session is not
        // enough to change it, the PIN is asked again (and counts as a try).
        if (on != g_cfg.static_ip || (on && (strcmp(c.ip, g_cfg.ip) || strcmp(c.gw, g_cfg.gw) ||
                                             strcmp(c.mask, g_cfg.mask)))) {
            const cJSON *pin = cJSON_GetObjectItem(b, "pin");
            bool locked = auth_lockout_left() > 0;
            if (locked || !cJSON_IsString(pin) || !auth_check_pin(pin->valuestring)) {
                cJSON_Delete(b);
                return locked ? send_err(req, "429 Too Many Requests", "bloqueado")
                              : send_err(req, "403 Forbidden", "PIN incorreto");
            }
        }
    }
    const cJSON *allow = cJSON_GetObjectItem(b, "allow");
    const cJSON *deny = cJSON_GetObjectItem(b, "deny");
    bool user_changed = false;
    if (cJSON_IsString(allow) && strlen(allow->valuestring) < 4000) {
        userlist_save(true, allow->valuestring);
        user_changed = true;
    }
    if (cJSON_IsString(deny) && strlen(deny->valuestring) < 4000) {
        userlist_save(false, deny->valuestring);
        user_changed = true;
    }
    cJSON_Delete(b);

    config_enforce(&c);
    g_cfg = c;
    esp_err_t err = config_save();
    if (user_changed) blocklist_reload_user();
    if (err != ESP_OK) return send_err(req, "500 Internal Server Error", esp_err_to_name(err));
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_update(httpd_req_t *req)
{
    REQUIRE_POST(req);
    blocklist_request_update();
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_profile_get(httpd_req_t *req)
{
    REQUIRE_AUTH(req);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, g_catholic ? "{\"catholic\":true}" : "{\"catholic\":false}");
}

static esp_err_t h_profile_post(httpd_req_t *req)
{
    REQUIRE_POST(req);
    cJSON *b = read_json(req, BODY_MAX);
    const cJSON *v = b ? cJSON_GetObjectItem(b, "catholic") : NULL;
    esp_err_t err = cJSON_IsBool(v) ? profile_set_catholic(cJSON_IsTrue(v)) : ESP_ERR_INVALID_ARG;
    cJSON_Delete(b);
    if (err != ESP_OK) return send_err(req, "400 Bad Request", "perfil invalido");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_fwcheck(httpd_req_t *req)
{
    REQUIRE_POST(req);
    fw_request_check();
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_fwupdate(httpd_req_t *req)
{
    REQUIRE_POST(req);
    if (!fw_request_update()) return send_err(req, "409 Conflict", "nenhuma versão nova");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// An open session is not enough: whoever finds the panel open must not be able to
// take it over. (A forgotten PIN is replaced at login, with the recovery code.)
static esp_err_t h_pin(httpd_req_t *req)
{
    REQUIRE_POST(req);
    if (auth_lockout_left()) return send_err(req, "429 Too Many Requests", "bloqueado");
    cJSON *b = read_json(req, LOGIN_MAX);
    const cJSON *p = b ? cJSON_GetObjectItem(b, "pin") : NULL;
    const cJSON *cur = b ? cJSON_GetObjectItem(b, "current") : NULL;
    // the new PIN is looked at first: a typo there must not cost a try
    bool valid = cJSON_IsString(p) && auth_pin_valid(p->valuestring);
    bool owner = valid && cJSON_IsString(cur) && auth_check_pin(cur->valuestring);
    esp_err_t err = owner ? auth_set_pin(p->valuestring) : ESP_OK;
    cJSON_Delete(b);
    if (!valid) return send_err(req, "400 Bad Request", "PIN precisa ter 6 a 12 dígitos");
    if (!owner) return send_err(req, "403 Forbidden", "PIN incorreto");
    if (err != ESP_OK) return send_err(req, "500 Internal Server Error", "nvs");
    end_sessions(session_of(req));
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

// ------------------------------------------------------- paired computers --

static esp_err_t h_pair_get(httpd_req_t *req)
{
    REQUIRE_AUTH(req);
    pair_info_t p[LUMEN_MAX_PAIRS];
    int n = pair_list(p, LUMEN_MAX_PAIRS);
    cJSON *a = cJSON_CreateArray();
    for (int i = 0; i < n; i++) {
        char id[9];
        snprintf(id, sizeof(id), "%02x%02x%02x%02x", p[i].id[0], p[i].id[1], p[i].id[2], p[i].id[3]);
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "id", id);
        cJSON_AddNumberToObject(o, "created", (double)p[i].created);
        cJSON_AddNumberToObject(o, "seen", p[i].seen_s);
        cJSON_AddStringToObject(o, "ver", p[i].ver);
        cJSON_AddStringToObject(o, "name", p[i].name);
        cJSON_AddItemToArray(a, o);
    }
    return send_json(req, a);
}

static esp_err_t h_pair_new(httpd_req_t *req)
{
    REQUIRE_POST(req);
    char code[LUMEN_PAIR_CODE];
    if (!pair_new(code)) return send_err(req, "409 Conflict", "limite de computadores");
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "code", code);
    return send_json(req, j);
}

static esp_err_t h_pair_remove(httpd_req_t *req)
{
    REQUIRE_POST(req);
    cJSON *b = read_json(req, LOGIN_MAX);
    const cJSON *v = b ? cJSON_GetObjectItem(b, "id") : NULL;
    unsigned x[4];
    bool ok = cJSON_IsString(v) && strlen(v->valuestring) == 8 &&
              sscanf(v->valuestring, "%2x%2x%2x%2x", &x[0], &x[1], &x[2], &x[3]) == 4;
    cJSON_Delete(b);
    if (!ok) return send_err(req, "400 Bad Request", "id");
    uint8_t id[4] = {(uint8_t)x[0], (uint8_t)x[1], (uint8_t)x[2], (uint8_t)x[3]};
    if (!pair_remove(id)) return send_err(req, "404 Not Found", "id");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static void reboot_later(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
}

static esp_err_t h_reboot(httpd_req_t *req)
{
    REQUIRE_POST(req);
    httpd_resp_sendstr(req, "{\"ok\":true}");
    xTaskCreate(reboot_later, "reboot", 2048, NULL, 1, NULL);
    return ESP_OK;
}

// Every route goes through here. A page on the internet can point its own name
// at our address (DNS rebinding) and talk to us as "same origin", but it cannot
// change the Host header the browser sends: only our names are served.
static esp_err_t guarded(httpd_req_t *req)
{
    char host[48], ipstr[16];
    uint32_t ip = net_ipv4();
    snprintf(ipstr, sizeof(ipstr), IPSTR, IP2STR((ip4_addr_t *)&ip));
    if (httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) != ESP_OK || !lumen_host_ok(host, ipstr))
        return send_err(req, "421 Misdirected Request", "abra http://lumen.local");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    return ((esp_err_t (*)(httpd_req_t *))req->user_ctx)(req);
}

void web_ui_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 24;
    cfg.stack_size = 8192;
    cfg.lru_purge_enable = true;
    httpd_handle_t srv;
    if (httpd_start(&srv, &cfg) != ESP_OK) {
        ESP_LOGE(TAG, "httpd failed to start");
        return;
    }
    const httpd_uri_t routes[] = {
        {.uri = "/", .method = HTTP_GET, .handler = h_index},
        {.uri = "/celular", .method = HTTP_GET, .handler = h_celular},
        {.uri = "/celular/lumen.mobileconfig", .method = HTTP_GET, .handler = h_mobileconfig},
        {.uri = "/qr.js", .method = HTTP_GET, .handler = h_qr},
        {.uri = "/api/status", .method = HTTP_GET, .handler = h_status},
        {.uri = "/api/login", .method = HTTP_POST, .handler = h_login},
        {.uri = "/api/setup", .method = HTTP_POST, .handler = h_setup},
        {.uri = "/api/setup/done", .method = HTTP_POST, .handler = h_setup_done},
        {.uri = "/api/recovery", .method = HTTP_POST, .handler = h_recovery},
        {.uri = "/api/logout", .method = HTTP_POST, .handler = h_logout},
        {.uri = "/api/recent", .method = HTTP_GET, .handler = h_recent},
        {.uri = "/api/config", .method = HTTP_GET, .handler = h_config_get},
        {.uri = "/api/config", .method = HTTP_POST, .handler = h_config_post},
        {.uri = "/api/update", .method = HTTP_POST, .handler = h_update},
        {.uri = "/api/profile", .method = HTTP_GET, .handler = h_profile_get},
        {.uri = "/api/profile", .method = HTTP_POST, .handler = h_profile_post},
        {.uri = "/api/fwcheck", .method = HTTP_POST, .handler = h_fwcheck},
        {.uri = "/api/fwupdate", .method = HTTP_POST, .handler = h_fwupdate},
        {.uri = "/api/pin", .method = HTTP_POST, .handler = h_pin},
        {.uri = "/api/pair", .method = HTTP_GET, .handler = h_pair_get},
        {.uri = "/api/pair/new", .method = HTTP_POST, .handler = h_pair_new},
        {.uri = "/api/pair/remove", .method = HTTP_POST, .handler = h_pair_remove},
        {.uri = "/api/reboot", .method = HTTP_POST, .handler = h_reboot},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        httpd_uri_t r = routes[i];
        r.user_ctx = (void *)r.handler;
        r.handler = guarded;
        ESP_ERROR_CHECK(httpd_register_uri_handler(srv, &r));
    }
    ESP_LOGI(TAG, "panel on http://lumen.local/");
}
