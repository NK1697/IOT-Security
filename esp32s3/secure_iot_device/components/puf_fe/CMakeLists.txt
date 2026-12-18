idf_component_register(
    SRCS "puf_fe.c" "puf_bch.c" "puf_sha256.c" "puf_device.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES nvs_flash mbedtls heap esp_system esp_hw_support bootloader_support log
)
