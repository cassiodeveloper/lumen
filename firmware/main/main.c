// SPDX-License-Identifier: GPL-3.0-or-later
// LUMEN DNS: family DNS filter for the Waveshare ESP32-S3-ETH.
#include <string.h>

#include "bootloader_random.h"
#include "driver/gpio.h"
#include "esp_app_desc.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mdns.h"

#include "lumen.h"

static const char *TAG = "lumen";

static void start_mdns(void)
{
    if (mdns_init() != ESP_OK) {
        ESP_LOGW(TAG, "mDNS failed, use the IP address instead of lumen.local");
        return;
    }
    mdns_hostname_set("lumen");
    mdns_instance_name_set("LUMEN DNS");
    mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
}

// Holding BOOT (GPIO0) for 10 s forgets the PIN, the recovery code and the
// paired computers and reboots; the panel then asks for a new PIN (setup
// wizard). The family's own allow and deny lists stay.
#define BOOT_GPIO     0
#define PIN_RESET_MS  10000

static void boot_button_task(void *arg)
{
    (void)arg;
    gpio_config_t io = {.pin_bit_mask = 1ULL << BOOT_GPIO, .mode = GPIO_MODE_INPUT,
                        .pull_up_en = GPIO_PULLUP_ENABLE};
    gpio_config(&io);
    int held = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        held = gpio_get_level(BOOT_GPIO) == 0 ? held + 100 : 0;
        led_set_override(held >= 3000 ? LED_OVERRIDE_PIN_RESET : LED_OVERRIDE_NONE);
        if (held == 3000) ESP_LOGW(TAG, "BOOT pressed: keep holding to reset the PIN");
        if (held >= PIN_RESET_MS) {
            ESP_LOGW(TAG, "resetting PIN, recovery code, paired computers and static IP, rebooting");
            auth_reset();
            pair_reset();
            g_cfg.static_ip = false;   // a wrong static IP must never lock the family out
            config_save();
            vTaskDelay(pdMS_TO_TICKS(200));
            esp_restart();
        }
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "LUMEN DNS %s", esp_app_get_description()->version);
    ESP_LOGI(TAG, "PSRAM free: %u KB", (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));

    // Wi-Fi and Bluetooth stay off, so keep the other noise source of the random
    // generator on: PINs, sessions and keys come from it. (Nothing here uses the ADC.)
    bootloader_random_enable();

    config_load();
    auth_init();
    pair_init();
    blocklist_init();        // serves from the flash copy right away (offline first)
    led_start();

    ESP_ERROR_CHECK(net_eth_start());
    if (!net_wait_ip(30000)) ESP_LOGW(TAG, "no IP yet, continuing (DHCP may still answer)");

    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    esp_netif_sntp_init(&sntp);

    dns_server_start();
    web_ui_start();
    start_mdns();
    blocklist_start_updater();
    fw_start();
#if CONFIG_ETH_USE_OPENETH   // in QEMU the button always reads as held: only when a test asks for it
    char hold[8];
    if (esp_flash_read(NULL, hold, 0x1F000, sizeof(hold)) == ESP_OK && memcmp(hold, "BOOTHELD", 8) == 0 &&
        esp_flash_erase_region(NULL, 0x1F000, 4096) == ESP_OK)
#endif
    xTaskCreate(boot_button_task, "boot_btn", 3072, NULL, 2, NULL);

    // Boot got this far with networking up: confirm the OTA image.
    esp_ota_mark_app_valid_cancel_rollback();
    ESP_LOGI(TAG, "ready. Point one device's DNS at this IP to test.");
    ESP_LOGI(TAG, "forgot the PIN? hold BOOT for 10 s and open the panel to create a new one");
}
