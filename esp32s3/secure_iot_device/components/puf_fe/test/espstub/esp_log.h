#pragma once
#include <stdio.h>
#define ESP_LOGI(t, f, ...) do { (void)(t); printf(f "\n", ##__VA_ARGS__); } while (0)
#define ESP_LOGW ESP_LOGI
#define ESP_LOGE ESP_LOGI
