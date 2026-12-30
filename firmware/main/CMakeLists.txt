idf_component_register(
    SRCS "main.c" "net_eth.c" "dns_server.c" "doh.c" "pair.c" "blocklist.c" "config.c" "web_ui.c" "led.c" "fw_update.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "web/index.html" "web/celular.html" "web/qr.min.js"
    EMBED_FILES "web/lumen.mobileconfig"
    REQUIRES lumen_core esp_eth esp_netif esp_event esp_http_client esp_http_server
             esp-tls mbedtls nvs_flash esp_partition spi_flash esp_driver_gpio esp_driver_spi esp_driver_rmt esp_https_ota
             esp_timer esp_psram json app_update esp_app_format bootloader_support)
