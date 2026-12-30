#pragma once
#include <pthread.h>
#include <stdlib.h>
#define portMAX_DELAY 0
typedef pthread_mutex_t *SemaphoreHandle_t;
static inline SemaphoreHandle_t xSemaphoreCreateMutex(void)
{ pthread_mutex_t *m = malloc(sizeof *m); pthread_mutex_init(m, NULL); return m; }
#define xSemaphoreTake(m, t) pthread_mutex_lock(m)
#define xSemaphoreGive(m) pthread_mutex_unlock(m)
typedef void (*TaskFunction_t)(void *);
static inline void *lumen_shim_thread(void *a) { void **v = a; ((TaskFunction_t)v[0])(v[1]); return NULL; }
static inline int xTaskCreatePinnedToCore(TaskFunction_t f, const char *n, int st, void *arg, int pr, void *h, int core)
{
    (void)n; (void)st; (void)pr; (void)h; (void)core;
    void **v = malloc(2 * sizeof(void *)); v[0] = (void *)f; v[1] = arg;
    pthread_t t; return pthread_create(&t, NULL, lumen_shim_thread, v) == 0;
}
#define vTaskDelete(x) pthread_exit(NULL)
