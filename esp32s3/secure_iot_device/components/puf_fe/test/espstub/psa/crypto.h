#pragma once
#include <stdint.h>
#include <stddef.h>
typedef int32_t psa_status_t; typedef uint32_t psa_key_id_t; typedef struct { int x; } psa_key_attributes_t;
#define PSA_SUCCESS 0
#define PSA_KEY_TYPE_ECC_PUBLIC_KEY(f) (0x4100|(f))
#define PSA_ECC_FAMILY_SECP_R1 0x12
#define PSA_KEY_USAGE_VERIFY_MESSAGE 0x800
#define PSA_ALG_ECDSA(h) (0x06000600|(h))
#define PSA_ALG_SHA_256 0x02000009
psa_key_attributes_t psa_key_attributes_init(void);
void psa_set_key_type(psa_key_attributes_t*, int); void psa_set_key_bits(psa_key_attributes_t*, size_t);
void psa_set_key_usage_flags(psa_key_attributes_t*, uint32_t); void psa_set_key_algorithm(psa_key_attributes_t*, uint32_t);
psa_status_t psa_import_key(const psa_key_attributes_t*, const uint8_t*, size_t, psa_key_id_t*);
void psa_reset_key_attributes(psa_key_attributes_t*);
psa_status_t psa_verify_message(psa_key_id_t, uint32_t, const uint8_t*, size_t, const uint8_t*, size_t);
psa_status_t psa_destroy_key(psa_key_id_t);
