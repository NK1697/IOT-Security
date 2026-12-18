# Track A2 self test for the vendored PQC libraries. Vectors come from Track B0:
# <repo>/server/pqc/vectors/pqc_vectors_lib.h (sha256 9c1529c6..., checked below).
set(PQC_VECTORS_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../../server/pqc/vectors")
get_filename_component(PQC_VECTORS_DIR "${PQC_VECTORS_DIR}" ABSOLUTE)
if(NOT EXISTS "${PQC_VECTORS_DIR}/pqc_vectors_lib.h")
    message(FATAL_ERROR "pqc_selftest: ${PQC_VECTORS_DIR}/pqc_vectors_lib.h not found (Track B0 output)")
endif()
file(SHA256 "${PQC_VECTORS_DIR}/pqc_vectors_lib.h" PQC_VECTORS_SHA)
if(NOT PQC_VECTORS_SHA STREQUAL "9c1529c6cddf39d447ed56c5321bd418d2783e7c76012ddd23f7f50837f0ba1c")
    message(FATAL_ERROR "pqc_selftest: pqc_vectors_lib.h sha256 ${PQC_VECTORS_SHA} is not the B0 reference 9c1529c6...")
endif()

idf_component_register(
    SRCS "pqc_selftest_core.c" "pqc_selftest_esp.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "${PQC_VECTORS_DIR}"
    PRIV_REQUIRES mlkem_native mldsa_native mbedtls freertos esp_timer esp_hw_support log heap
)
