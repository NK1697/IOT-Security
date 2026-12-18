/*
 * pqc_session.h - Track A3: device side of the PQC handshake and session records
 * (PQC_PUF_UPGRADE_PLAN.md §2 key hierarchy, §3.1-§3.4 wire formats, which are normative).
 *
 * Portable C: no ESP-IDF includes. Classical crypto comes from pqc_crypto.h, ML-KEM-512 from
 * mlkem_native (siot_mlkem512_*), ML-DSA-44 verify from mldsa_native (siot_mldsa44_*).
 *
 * Device flow:
 *   pqc_derive_static(seed64, ek_static, device_id)        once per boot (or at provisioning)
 *   pqc_client_hello(s, ..., msg1)                         -> POST /pqc/v1/hs/init
 *   pqc_client_server_hello(s, msg2, seed64, pk, msg3)     -> POST /pqc/v1/hs/finish
 *   pqc_client_server_finished(s, msg4)                    session OPEN
 *   pqc_record_seal / pqc_record_open                      -> POST /pqc/v1/s/<session_id hex>
 *   pqc_session_wipe(s)
 * Any error is final for the session: wipe and start over (no reply on failure, §3.2).
 */
#ifndef PQC_SESSION_H
#define PQC_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* §3 sizes (ML-KEM-512 / ML-DSA-44). */
#define PQC_EK_LEN          800
#define PQC_DK_LEN          1632
#define PQC_CT_LEN          768
#define PQC_SS_LEN          32
#define PQC_SEED64_LEN      64
#define PQC_MLDSA_PK_LEN    1312
#define PQC_MLDSA_SIG_LEN   2420
#define PQC_DEVICE_ID_LEN   16
#define PQC_SID_LEN         16
#define PQC_NONCE_LEN       32
#define PQC_HDR_LEN         8
#define PQC_CH_LEN          860
#define PQC_SH_LEN          4012
#define PQC_SH_SIGNED_LEN   1592
#define PQC_FIN_LEN         56
#define PQC_ALERT_LEN       26
#define PQC_REC_HDR_LEN     12
#define PQC_REC_TAG_LEN     16
#define PQC_REC_MAX_PLAIN   16384
#define PQC_REC_OVERHEAD    (PQC_REC_HDR_LEN + PQC_REC_TAG_LEN)

/* Message types (§3.1) and record types (§3.4). */
#define PQC_T_CLIENT_HELLO     0x01
#define PQC_T_SERVER_HELLO     0x02
#define PQC_T_CLIENT_FINISHED  0x03
#define PQC_T_SERVER_FINISHED  0x04
#define PQC_T_ALERT            0x0F
#define PQC_R_CTRL_REQ   0x10
#define PQC_R_CTRL_RESP  0x11
#define PQC_R_MANIFEST   0x20
#define PQC_R_FW_CHUNK   0x21
#define PQC_R_FW_END     0x22
#define PQC_R_ATTEST_CHAL 0x30
#define PQC_R_ATTEST_RESP 0x31
#define PQC_R_CLOSE      0x7F

/* Labels and contexts (§2, §3.2). ASCII, no terminator on the wire. */
#define PQC_LABEL_DEVID     "secure-iot/devid/v1"
#define PQC_LABEL_HS_KEYS   "secure-iot/hs/v1/keys"
#define PQC_CTX_HS_SERVER   "secure-iot/hs/v1/server"
#define PQC_LBL_CF          "client finished"
#define PQC_LBL_SF          "server finished"

/* Errors. pqc_err_step() gives the step names used by the B4 vectors. */
typedef enum {
    PQC_OK = 0,
    PQC_E_SH_LENGTH,        /* "sh_length"       */
    PQC_E_SH_HEADER,        /* "sh_header"       */
    PQC_E_SERVER_SIG,       /* "server_sig"      */
    PQC_E_DECAPS,           /* "decaps"          */
    PQC_E_SF_LENGTH,        /* "sf_length"       */
    PQC_E_SF_HEADER,        /* "sf_header"       */
    PQC_E_SF_SESSION,       /* "sf_session"      */
    PQC_E_SERVER_FINISHED,  /* "server_finished" */
    PQC_E_REC_HEADER,       /* "rec_header"      */
    PQC_E_REC_SEQ,          /* "rec_seq"         */
    PQC_E_REC_AUTH,         /* "rec_auth"        */
    PQC_E_REC_TOO_BIG,      /* record longer than the caller's buffer (valid but unsupported) */
    PQC_E_STATE,            /* call out of order */
    PQC_E_ARG,
    PQC_E_RNG,
    PQC_E_CRYPTO,           /* primitive failed (not an authentication failure) */
    PQC_E_KEYGEN,
} pqc_err_t;

const char *pqc_err_step(pqc_err_t e);

/* RNG hook: production passes NULL (pqc_random()); the host test passes a deterministic one.
 * Call order in pqc_client_hello: 1) eph_seed64 (64 B, keypair_derand), 2) nonce_c (32 B). */
typedef int (*pqc_rng_fn)(void *ctx, uint8_t *out, size_t len);

typedef enum {
    PQC_ST_IDLE = 0,
    PQC_ST_HELLO_SENT,
    PQC_ST_FINISHED_SENT,
    PQC_ST_OPEN,
    PQC_ST_FAILED,
} pqc_state_t;

typedef struct {
    pqc_state_t state;
    uint8_t device_id[PQC_DEVICE_ID_LEN];
    uint8_t msg1[PQC_CH_LEN];                 /* kept for the transcript */
    uint8_t dk_eph[PQC_DK_LEN];               /* secret: lives HELLO_SENT -> server hello */
    uint8_t session_id[PQC_SID_LEN];
    uint8_t th[32];
    uint8_t k_c2s[32], k_s2c[32], iv_c2s[12], iv_s2c[12], k_sf[32];   /* secret */
    uint64_t send_seq, recv_seq;
#ifdef PQC_SESSION_TEST_HOOKS
    uint8_t dbg_ss_s[32], dbg_ss_e[32], dbg_prk[32], dbg_okm[152], dbg_k_cf[32];
#endif
} pqc_session_t;   /* ~2.8 KB: allocate statically, wipe with pqc_session_wipe() */

/* §2: (ek_static, dk_static) = KeyGen_internal(d, z) from seed64 = d||z;
 * device_id = SHA-256("secure-iot/devid/v1" || ek_static)[0:16]. dk_static is wiped here.
 * ek_static / device_id may be NULL if not wanted. */
pqc_err_t pqc_derive_static(const uint8_t seed64[PQC_SEED64_LEN], uint8_t *ek_static,
                            uint8_t *device_id);

/* Msg1 ClientHello. device_id from pqc_derive_static(). rng NULL -> pqc_random(). */
pqc_err_t pqc_client_hello(pqc_session_t *s, const uint8_t device_id[PQC_DEVICE_ID_LEN],
                           uint32_t fw_version, pqc_rng_fn rng, void *rng_ctx,
                           uint8_t msg1_out[PQC_CH_LEN]);

/* Msg2 ServerHello -> Msg3 ClientFinished. Order: sh_length, sh_header, server_sig (ML-DSA-44
 * over Msg1 || Msg2[0:1592], ctx "secure-iot/hs/v1/server"), decaps both, key schedule.
 * seed64 is the static KEM seed (dk_static is rebuilt from it and wiped). */
pqc_err_t pqc_client_server_hello(pqc_session_t *s, const uint8_t *msg2, size_t msg2_len,
                                  const uint8_t seed64[PQC_SEED64_LEN],
                                  const uint8_t server_pk[PQC_MLDSA_PK_LEN],
                                  uint8_t msg3_out[PQC_FIN_LEN]);

/* Msg4 ServerFinished: sf_length, sf_header, sf_session, server_finished. */
pqc_err_t pqc_client_server_finished(pqc_session_t *s, const uint8_t *msg4, size_t msg4_len);

/* Seal one c2s record into out (needs len + 28 bytes). */
pqc_err_t pqc_record_seal(pqc_session_t *s, uint8_t rec_type, const uint8_t *pt, size_t len,
                          uint8_t *out, size_t out_cap, size_t *out_len);

/* Parse the 12-byte header of the next s2c record: rec_header checks (flags 0, known type,
 * len <= 16384) and rec_seq (must equal the next expected seq). Gives the plaintext length;
 * the whole record is PQC_REC_OVERHEAD + *len bytes. Does not advance the sequence. */
pqc_err_t pqc_record_peek(const pqc_session_t *s, const uint8_t hdr[PQC_REC_HDR_LEN],
                          uint8_t *rec_type, size_t *len);

/* Open the next s2c record (exactly one, rec_len bytes). Checks as peek, then GCM (rec_auth).
 * On success advances recv_seq. pt needs len bytes. */
pqc_err_t pqc_record_open(pqc_session_t *s, const uint8_t *rec, size_t rec_len,
                          uint8_t *rec_type, uint8_t *pt, size_t pt_cap, size_t *pt_len);

/* If msg is a well-formed 26-byte Alert, return its code (1..255), else 0. Alerts are
 * unauthenticated: treat as "abort, retry later". */
int pqc_parse_alert(const uint8_t *msg, size_t len);

void pqc_session_wipe(pqc_session_t *s);

/* Lowercase hex of the session id (33 bytes incl. NUL) for the /pqc/v1/s/<hex> URL. */
void pqc_session_id_hex(const pqc_session_t *s, char out[2 * PQC_SID_LEN + 1]);

#ifdef __cplusplus
}
#endif

#endif /* PQC_SESSION_H */
