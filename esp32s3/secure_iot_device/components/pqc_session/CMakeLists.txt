# Track A3 (handshake client) + A4 (manifest v2 OTA). Portable core: pqc_session.c, pqc_manifest.c.
# Interop vectors (Track B4/B2) are read from <repo>/server/pqc/vectors and pinned by SHA-256.
set(PQC_VECTORS_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../../server/pqc/vectors")
get_filename_component(PQC_VECTORS_DIR "${PQC_VECTORS_DIR}" ABSOLUTE)
foreach(pair "pqc_session_vectors.h=82867c93b28e06dbb6a166310d060d005fe90bedc7531f15e4a61dbdb2812f66"
             "manifest_vectors.h=c8395d036e678f82e0ad0fe07fc57d9c413cd2573d3ff6d7aa8fe8660954cf58")
    string(REPLACE "=" ";" kv "${pair}")
    list(GET kv 0 f)
    list(GET kv 1 want)
    if(NOT EXISTS "${PQC_VECTORS_DIR}/${f}")
        message(FATAL_ERROR "pqc_session: ${PQC_VECTORS_DIR}/${f} not found (Track B2/B4 output)")
    endif()
    file(SHA256 "${PQC_VECTORS_DIR}/${f}" got)
    if(NOT got STREQUAL want)
        message(FATAL_ERROR "pqc_session: ${f} sha256 ${got} != pinned ${want}")
    endif()
endforeach()

idf_component_register(
    SRCS "pqc_session.c" "pqc_manifest.c" "pqc_crypto_psa.c" "pqc_client_esp.c" "pqc_vectors_test.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "${PQC_VECTORS_DIR}"
    REQUIRES esp_common
    PRIV_REQUIRES mlkem_native mldsa_native mbedtls esp_http_client app_update nvs_flash puf_fe
                  freertos esp_timer log esp_partition esp_hw_support
)
