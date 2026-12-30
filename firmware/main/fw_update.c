// SPDX-License-Identifier: GPL-3.0-or-later
// Firmware updates from the public GitHub releases of LUMEN DNS.
//
// The device asks the GitHub API for the latest release, compares its tag with
// the running version and, only when the owner presses the button in the
// panel, downloads the "*-app-ota.bin" asset into the other OTA slot.
// The new image must be signed with the same key as the running one.
// DNS keeps answering during the download; the device restarts at the end.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lumen.h"

static const char *TAG = "fw";

#define API_URL   "https://api.github.com/repos/" LUMEN_GITHUB_REPO "/releases/latest"
#define JSON_MAX  (128 * 1024)
#define CHECK_EVERY_US (12LL * 3600 * 1000000)
#define MIN_RECHECK_US (10LL * 60 * 1000000)

static TaskHandle_t s_task;
static volatile fw_state_t s_state = FW_IDLE;
static char s_latest[24];
static char s_asset[400];
static char s_err[64];
static int64_t s_checked_at;   // esp_timer time of last finished check, 0 = never
static volatile bool s_want_update;

static bool newer_available(void)
{
    return s_latest[0] && s_asset[0] &&
           lumen_version_num(s_latest) > lumen_version_num(esp_app_get_description()->version);
}

static void check_latest(void)
{
    s_state = FW_CHECKING;
    s_err[0] = 0;
    char *buf = heap_caps_malloc(JSON_MAX, MALLOC_CAP_SPIRAM);
    if (!buf) { snprintf(s_err, sizeof(s_err), "sem memoria"); goto out; }

    esp_http_client_config_t cfg = {
        .url = API_URL,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 15000,
        .buffer_size = 4096,
        .user_agent = "lumen-dns",
    };
    esp_http_client_handle_t h = esp_http_client_init(&cfg);
    esp_http_client_set_header(h, "Accept", "application/vnd.github+json");
    int len = 0, status = 0;
    if (esp_http_client_open(h, 0) == ESP_OK) {
        esp_http_client_fetch_headers(h);
        status = esp_http_client_get_status_code(h);
        int r;
        while (len < JSON_MAX - 1 && (r = esp_http_client_read(h, buf + len, JSON_MAX - 1 - len)) > 0) len += r;
    }
    esp_http_client_cleanup(h);
    buf[len] = 0;

    if (status != 200) {
        snprintf(s_err, sizeof(s_err), status == 404 ? "nenhuma versao publicada" : "GitHub respondeu %d", status);
        goto out;
    }
    cJSON *j = cJSON_Parse(buf);
    const cJSON *tag = cJSON_GetObjectItem(j, "tag_name");
    const cJSON *assets = cJSON_GetObjectItem(j, "assets");
    if (!cJSON_IsString(tag)) {
        snprintf(s_err, sizeof(s_err), "resposta invalida");
    } else {
        snprintf(s_latest, sizeof(s_latest), "%s", tag->valuestring[0] == 'v' ? tag->valuestring + 1 : tag->valuestring);
        s_asset[0] = 0;
        const cJSON *a;
        cJSON_ArrayForEach(a, assets) {
            const cJSON *n = cJSON_GetObjectItem(a, "name");
            const cJSON *u = cJSON_GetObjectItem(a, "browser_download_url");
            if (cJSON_IsString(n) && cJSON_IsString(u)) {
                size_t nl = strlen(n->valuestring);
                if (nl > 12 && !strcmp(n->valuestring + nl - 12, "-app-ota.bin")) {
                    snprintf(s_asset, sizeof(s_asset), "%s", u->valuestring);
                    break;
                }
            }
        }
        ESP_LOGI(TAG, "latest %s (running %s)%s", s_latest, esp_app_get_description()->version,
                 newer_available() ? ", update available" : "");
    }
    cJSON_Delete(j);
out:
    free(buf);
    if (s_err[0]) ESP_LOGW(TAG, "check failed: %s", s_err);
    s_checked_at = esp_timer_get_time();
    s_state = s_err[0] ? FW_ERROR : FW_IDLE;
}

static void do_update(void)
{
    s_state = FW_UPDATING;
    s_err[0] = 0;
    led_set_override(LED_OVERRIDE_FW_UPDATE);
    ESP_LOGI(TAG, "downloading %s", s_asset);
    esp_http_client_config_t http = {
        .url = s_asset,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = 30000,
        .buffer_size = 4096,
        .buffer_size_tx = 2048,  // GitHub redirects to long signed URLs
        .max_redirection_count = 5,
        .keep_alive_enable = true,
        .user_agent = "lumen-dns",
    };
    esp_https_ota_config_t ota = {.http_config = &http};
    esp_https_ota_handle_t oh = NULL;
    esp_err_t err = esp_https_ota_begin(&ota, &oh);
    if (err == ESP_OK) {
        esp_app_desc_t d;
        err = esp_https_ota_get_img_desc(oh, &d);
        if (err == ESP_OK && strcmp(d.project_name, esp_app_get_description()->project_name)) {
            snprintf(s_err, sizeof(s_err), "arquivo nao e do LUMEN");
            err = ESP_ERR_INVALID_VERSION;
        } else if (err == ESP_OK && lumen_version_num(d.version) <= lumen_version_num(esp_app_get_description()->version)) {
            // An old release is signed too: never go back to it under a new tag.
            snprintf(s_err, sizeof(s_err), "arquivo de versao antiga");
            err = ESP_ERR_INVALID_VERSION;
        }
        // One call moves one chunk: keep going until it stops saying "in progress".
        if (err == ESP_OK) {
            do err = esp_https_ota_perform(oh);
            while (err == ESP_ERR_HTTPS_OTA_IN_PROGRESS);
        }
        if (err == ESP_OK && !esp_https_ota_is_complete_data_received(oh)) err = ESP_FAIL;
        // finish() checks the signature against the key of the running firmware
        // and only then changes the slot used at the next start.
        if (err == ESP_OK) err = esp_https_ota_finish(oh);
        else esp_https_ota_abort(oh);
    }
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "update ok, restarting");
        vTaskDelay(pdMS_TO_TICKS(1500));
        esp_restart();
    }
    if (err == ESP_ERR_OTA_VALIDATE_FAILED) snprintf(s_err, sizeof(s_err), "arquivo recusado, sem assinatura valida");
    if (!s_err[0]) snprintf(s_err, sizeof(s_err), "falhou: %s", esp_err_to_name(err));
    ESP_LOGE(TAG, "%s", s_err);
    led_set_override(LED_OVERRIDE_NONE);
    s_state = FW_ERROR;
}

static void fw_task(void *arg)
{
    while (!net_ipv4()) vTaskDelay(pdMS_TO_TICKS(1000));
    vTaskDelay(pdMS_TO_TICKS(20000));  // let the blocklist download go first
    for (;;) {
        if (s_want_update) {
            s_want_update = false;
            if (newer_available()) do_update();
        } else {
            check_latest();
        }
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(CHECK_EVERY_US / 1000));
    }
}

void fw_start(void)
{
    xTaskCreatePinnedToCore(fw_task, "fw", 8192, NULL, 2, &s_task, 1);
}

void fw_request_check(void)
{
    if (!s_task || s_state == FW_UPDATING || s_state == FW_CHECKING) return;
    if (s_checked_at && esp_timer_get_time() - s_checked_at < MIN_RECHECK_US) return;
    xTaskNotifyGive(s_task);
}

bool fw_request_update(void)
{
    if (!s_task || s_state == FW_UPDATING || !newer_available()) return false;
    s_want_update = true;
    xTaskNotifyGive(s_task);
    return true;
}

void fw_get_info(fw_info_t *out)
{
    out->state = s_state;
    out->available = newer_available();
    snprintf(out->latest, sizeof(out->latest), "%s", s_latest);
    snprintf(out->error, sizeof(out->error), "%s", s_err);
}
