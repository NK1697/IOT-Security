idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES
        esp_wifi
        esp_event
        esp_netif
        nvs_flash
        esp_http_client
        mbedtls
        app_update
        puf_fe
        pqc_selftest
        pqc_session
)