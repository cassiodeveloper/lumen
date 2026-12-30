// SPDX-License-Identifier: GPL-3.0-or-later
// W5500 Ethernet bring-up for the Waveshare ESP32-S3-ETH.
#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_eth.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "lwip/ip4_addr.h"

#include "lumen.h"

// Waveshare ESP32-S3-ETH wiring (W5500 is not on the header pins)
#define ETH_SPI_HOST  SPI2_HOST
#define ETH_PIN_MOSI  11
#define ETH_PIN_MISO  12
#define ETH_PIN_SCLK  13
#define ETH_PIN_CS    14
#define ETH_PIN_INT   10
#define ETH_PIN_RST   9
#define ETH_SPI_MHZ   20

static const char *TAG = "eth";
static esp_netif_t *s_netif;
static EventGroupHandle_t s_ev;
#define GOT_IP BIT0

// The device asks its own DNS server, whatever DHCP says: that is the only way
// out that is both filtered and encrypted (it dials the resolvers by address).
static void set_own_resolvers(void)
{
    esp_netif_dns_info_t dns = {0};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = ipaddr_addr("127.0.0.1");
    esp_netif_set_dns_info(s_netif, ESP_NETIF_DNS_MAIN, &dns);
    esp_netif_set_dns_info(s_netif, ESP_NETIF_DNS_BACKUP, &dns);
}

static volatile bool s_link;
bool net_link_up(void) { return s_link; }

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == ETH_EVENT) {
        if (id == ETHERNET_EVENT_CONNECTED) { ESP_LOGI(TAG, "link up"); s_link = true; }
        if (id == ETHERNET_EVENT_DISCONNECTED) {
            ESP_LOGW(TAG, "link down");
            s_link = false;
            xEventGroupClearBits(s_ev, GOT_IP);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "IP " IPSTR "  mask " IPSTR "  gw " IPSTR, IP2STR(&e->ip_info.ip),
                 IP2STR(&e->ip_info.netmask), IP2STR(&e->ip_info.gw));
        set_own_resolvers();
        xEventGroupSetBits(s_ev, GOT_IP);
    }
}

esp_err_t net_eth_start(void)
{
    s_ev = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_config_t ncfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&ncfg);

    if (g_cfg.static_ip && g_cfg.ip[0]) {
        esp_netif_dhcpc_stop(s_netif);
        esp_netif_ip_info_t ip = {0};
        ip.ip.addr = ipaddr_addr(g_cfg.ip);
        ip.gw.addr = ipaddr_addr(g_cfg.gw);
        ip.netmask.addr = ipaddr_addr(g_cfg.mask[0] ? g_cfg.mask : "255.255.255.0");
        ESP_ERROR_CHECK(esp_netif_set_ip_info(s_netif, &ip));
        set_own_resolvers();
    }

#if CONFIG_ETH_USE_OPENETH   // QEMU build (test/qemu)
    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.autonego_timeout_ms = 100;
    esp_eth_mac_t *mac = esp_eth_mac_new_openeth(&mac_cfg);
    esp_eth_phy_t *phy = esp_eth_phy_new_dp83848(&phy_cfg);
#else
    gpio_install_isr_service(0);
    spi_bus_config_t bus = {
        .mosi_io_num = ETH_PIN_MOSI,
        .miso_io_num = ETH_PIN_MISO,
        .sclk_io_num = ETH_PIN_SCLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(ETH_SPI_HOST, &bus, SPI_DMA_CH_AUTO));

    spi_device_interface_config_t dev = {
        .mode = 0,
        .clock_speed_hz = ETH_SPI_MHZ * 1000 * 1000,
        .queue_size = 20,
        .spics_io_num = ETH_PIN_CS,
    };
    eth_w5500_config_t w5500 = ETH_W5500_DEFAULT_CONFIG(ETH_SPI_HOST, &dev);
    w5500.int_gpio_num = ETH_PIN_INT;

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    mac_cfg.rx_task_stack_size = 4096;
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.reset_gpio_num = ETH_PIN_RST;

    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&w5500, &mac_cfg);
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_cfg);
#endif
    esp_eth_config_t cfg = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&cfg, &eth));

    // W5500 has no factory MAC: use the one Espressif burned for Ethernet.
    uint8_t mac_addr[6];
    ESP_ERROR_CHECK(esp_read_mac(mac_addr, ESP_MAC_ETH));
    ESP_ERROR_CHECK(esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, mac_addr));
    ESP_LOGI(TAG, "MAC %02x:%02x:%02x:%02x:%02x:%02x", mac_addr[0], mac_addr[1], mac_addr[2],
             mac_addr[3], mac_addr[4], mac_addr[5]);

    ESP_ERROR_CHECK(esp_netif_attach(s_netif, esp_eth_new_netif_glue(eth)));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_event, NULL));
    esp_netif_set_hostname(s_netif, "lumen");
    return esp_eth_start(eth);
}

bool net_wait_ip(uint32_t timeout_ms)
{
    if (g_cfg.static_ip && g_cfg.ip[0]) return true;
    return xEventGroupWaitBits(s_ev, GOT_IP, pdFALSE, pdTRUE, pdMS_TO_TICKS(timeout_ms)) & GOT_IP;
}

esp_netif_t *net_netif(void) { return s_netif; }

void net_route(char gw[16], char mask[16])
{
    esp_netif_ip_info_t ip;
    gw[0] = mask[0] = '\0';
    if (!s_netif || esp_netif_get_ip_info(s_netif, &ip) != ESP_OK || !ip.gw.addr) return;
    esp_ip4addr_ntoa(&ip.gw, gw, 16);
    esp_ip4addr_ntoa(&ip.netmask, mask, 16);
}

uint32_t net_ipv4(void)
{
    esp_netif_ip_info_t ip;
    if (!s_netif || esp_netif_get_ip_info(s_netif, &ip) != ESP_OK) return 0;
    return ip.ip.addr;
}
