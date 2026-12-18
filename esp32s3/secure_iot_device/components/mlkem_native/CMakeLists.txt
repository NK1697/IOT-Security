# mlkem-native v2.1.0 (pq-code-package), ML-KEM-512, portable C backend. See VENDOR.md.
idf_component_register(
    SRCS "mlkem/mlkem_native.c"
    INCLUDE_DIRS "mlkem" "port"
    PRIV_REQUIRES mbedtls esp_hw_support
)
# Same config for the library and every includer of mlkem_native.h.
target_compile_definitions(${COMPONENT_LIB} PUBLIC "MLK_CONFIG_FILE=\"siot_mlkem_config.h\"")
# Crypto at -O2 even when the app is built with -Og (CONFIG_COMPILER_OPTIMIZATION_DEBUG).
target_compile_options(${COMPONENT_LIB} PRIVATE -O2)
