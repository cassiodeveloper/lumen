#pragma once
#include <stdbool.h>
#include "esp_err.h"
typedef struct fake_http *esp_http_client_handle_t;
typedef enum { HTTP_EVENT_ON_DATA = 1 } esp_http_client_event_id_t;
typedef struct { esp_http_client_event_id_t event_id; esp_http_client_handle_t client; void *data; int data_len; void *user_data; } esp_http_client_event_t;
typedef struct {
    const char *url; esp_err_t (*event_handler)(esp_http_client_event_t *); void *user_data; void *crt_bundle_attach;
    int timeout_ms, buffer_size, max_redirection_count; const char *user_agent;
} esp_http_client_config_t;
esp_http_client_handle_t esp_http_client_init(const esp_http_client_config_t *c);
esp_err_t esp_http_client_perform(esp_http_client_handle_t h);
int esp_http_client_get_status_code(esp_http_client_handle_t h);
bool esp_http_client_is_complete_data_received(esp_http_client_handle_t h);
void esp_http_client_cleanup(esp_http_client_handle_t h);
