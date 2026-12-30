#pragma once
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef struct { pthread_mutex_t m; pthread_cond_t c; size_t n, sz, head, used; char *b; } *QueueHandle_t;
#define pdTRUE 1
#define pdMS_TO_TICKS(x) (x)
static inline QueueHandle_t xQueueCreate(size_t n, size_t sz)
{ QueueHandle_t q = calloc(1, sizeof *q); pthread_mutex_init(&q->m, 0); pthread_cond_init(&q->c, 0); q->n = n; q->sz = sz; q->b = malloc(n * sz); return q; }
static inline int xQueueSend(QueueHandle_t q, const void *v, int t)
{ (void)t; pthread_mutex_lock(&q->m); int ok = q->used < q->n;
  if (ok) { memcpy(q->b + (q->head + q->used++) % q->n * q->sz, v, q->sz); pthread_cond_signal(&q->c); }
  pthread_mutex_unlock(&q->m); return ok; }
static inline int xQueueReceive(QueueHandle_t q, void *v, long t)
{ (void)t; pthread_mutex_lock(&q->m); while (!q->used) pthread_cond_wait(&q->c, &q->m);
  memcpy(v, q->b + q->head * q->sz, q->sz); q->head = (q->head + 1) % q->n; q->used--; pthread_mutex_unlock(&q->m); return 1; }
