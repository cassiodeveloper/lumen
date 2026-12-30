#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
typedef struct { size_t size; } esp_partition_t;
typedef uint32_t esp_partition_mmap_handle_t;
#define ESP_PARTITION_TYPE_DATA 1
#define ESP_PARTITION_MMAP_DATA 0
const esp_partition_t *esp_partition_find_first(int type, int sub, const char *label);
esp_err_t esp_partition_read(const esp_partition_t *p, size_t at, void *out, size_t n);
esp_err_t esp_partition_write(const esp_partition_t *p, size_t at, const void *in, size_t n);
esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t at, size_t n);
esp_err_t esp_partition_mmap(const esp_partition_t *p, size_t at, size_t n, int kind, const void **out, esp_partition_mmap_handle_t *h);
void esp_partition_munmap(esp_partition_mmap_handle_t h);
