typedef void *TaskHandle_t;
#define vTaskDelay(x) ((void)0)
#define xTaskNotifyGive(t) ((void)(t))
#define ulTaskNotifyTake(c, t) ((void)(t))
#define pdTRUE 1
#define pdMS_TO_TICKS(x) (x)
