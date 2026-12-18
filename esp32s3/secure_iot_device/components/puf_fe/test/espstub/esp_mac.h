#pragma once
/* Host stub of ESP-IDF esp_mac.h (esp_hw_support). The mock test supplies the definition. */
#include <stdint.h>
#include "esp_err.h"
esp_err_t esp_efuse_mac_get_default(uint8_t *mac);
