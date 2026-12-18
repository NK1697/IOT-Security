#pragma once
/* Host stub: only the reset reasons puf_device.c looks at (values are not IDF's). */
typedef enum { ESP_RST_UNKNOWN, ESP_RST_POWERON, ESP_RST_EXT, ESP_RST_SW, ESP_RST_PANIC, ESP_RST_DEEPSLEEP } esp_reset_reason_t;
esp_reset_reason_t esp_reset_reason(void);
