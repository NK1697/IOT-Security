# mldsa-native v2.1.0 (pq-code-package), ML-DSA-44 verify-only, REDUCE_RAM, portable C. See VENDOR.md.
idf_component_register(
    SRCS "mldsa/mldsa_native.c"
    INCLUDE_DIRS "mldsa" "port"
    PRIV_REQUIRES mbedtls
)
target_compile_definitions(${COMPONENT_LIB} PUBLIC "MLD_CONFIG_FILE=\"siot_mldsa_config.h\"")
target_compile_options(${COMPONENT_LIB} PRIVATE -O2)
