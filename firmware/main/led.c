// SPDX-License-Identifier: GPL-3.0-or-later
// Status LED: the WS2812 RGB on GPIO21 of the Waveshare ESP32-S3-ETH.
//   white  .......... booting
//   green ........... protecting
//   blue, breathing . downloading lists (protection stays on)
//   amber ........... running, but with a warning (no list yet, a list failed, last resort DNS in use)
//   red, breathing .. no network (no IP)
//   white, blinking . BOOT held, PIN reset countdown
#include <math.h>
#include <string.h>

#include "driver/rmt_encoder.h"
#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "lumen.h"

#define LED_GPIO      21
#define RMT_HZ        10000000   // 0.1 us per tick
#define MAX_BRIGHT    40         // of 255: a status light, not a lamp

static const char *TAG = "led";
static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static volatile led_override_t s_override = LED_OVERRIDE_NONE;

void led_set_override(led_override_t o) { s_override = o; }

static void write_rgb(uint8_t r, uint8_t g, uint8_t b)
{
    uint8_t grb[3] = {g, r, b};   // WS2812 wants green first
    rmt_transmit_config_t tx = {.loop_count = 0};
    if (rmt_transmit(s_chan, s_enc, grb, sizeof(grb), &tx) == ESP_OK)
        rmt_tx_wait_all_done(s_chan, 20);
}

static void show(float r, float g, float b, float level)
{
    if (level < 0) level = 0;
    if (level > 1) level = 1;
    float k = level * MAX_BRIGHT;
    write_rgb((uint8_t)(r * k), (uint8_t)(g * k), (uint8_t)(b * k));
}

static void led_task(void *arg)
{
    (void)arg;
    for (;;) {
        float t = (float)(esp_timer_get_time() / 1000) / 1000.0f;   // seconds
        float breathe = 0.25f + 0.75f * (0.5f + 0.5f * sinf(t * 2.2f));
        blocklist_info_t bi;
        blocklist_get_info(&bi);

        if (s_override == LED_OVERRIDE_PIN_RESET) {
            show(1, 1, 1, ((int)(t * 6) & 1) ? 1.0f : 0.0f);
        } else if (!net_link_up() || net_ipv4() == 0) {
            show(1, 0, 0, breathe);
        } else if (bi.updating || s_override == LED_OVERRIDE_FW_UPDATE) {
            show(0.1f, 0.3f, 1, breathe);
        } else if (bi.hashes == 0 || bi.last_error[0] || doh_fallback()) {
            show(1, 0.55f, 0, 0.8f);
        } else {
            show(0, 1, 0, 0.6f);
        }
        vTaskDelay(pdMS_TO_TICKS(40));
    }
}

void led_start(void)
{
    rmt_tx_channel_config_t ch = {
        .gpio_num = LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RMT_HZ,
        .mem_block_symbols = 64,
        .trans_queue_depth = 2,
    };
    rmt_bytes_encoder_config_t bytes = {
        .bit0 = {.level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9},   // 0.3 / 0.9 us
        .bit1 = {.level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3},   // 0.9 / 0.3 us
        .flags.msb_first = 1,
    };
    if (rmt_new_tx_channel(&ch, &s_chan) != ESP_OK || rmt_new_bytes_encoder(&bytes, &s_enc) != ESP_OK ||
        rmt_enable(s_chan) != ESP_OK) {
        ESP_LOGW(TAG, "status LED unavailable");
        return;
    }
    show(1, 1, 1, 0.5f);   // booting
    xTaskCreate(led_task, "led", 3072, NULL, 1, NULL);
}
