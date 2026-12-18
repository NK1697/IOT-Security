/* pqc_session.c - Track A3 portable core: handshake (§3.2), key schedule, records (§3.4). */
#include <string.h>

#include "pqc_session.h"
#include "pqc_crypto.h"
#include "mlkem_native.h"
#include "mldsa_native.h"

_Static_assert(PQC_EK_LEN == MLKEM512_PUBLICKEYBYTES, "ek");
_Static_assert(PQC_DK_LEN == MLKEM512_SECRETKEYBYTES, "dk");
_Static_assert(PQC_CT_LEN == MLKEM512_CIPHERTEXTBYTES, "ct");
_Static_assert(PQC_MLDSA_PK_LEN == MLDSA44_PUBLICKEYBYTES, "mldsa pk");
_Static_assert(PQC_MLDSA_SIG_LEN == MLDSA44_BYTES, "mldsa sig");
_Static_assert(PQC_CH_LEN == PQC_HDR_LEN + PQC_DEVICE_ID_LEN + 4 + PQC_NONCE_LEN + PQC_EK_LEN, "msg1");
_Static_assert(PQC_SH_LEN == PQC_SH_SIGNED_LEN + PQC_MLDSA_SIG_LEN, "msg2");

#define KS_LEN 152

/* Large temporaries live here, not on the task stack (one session at a time). Wiped after use. */
static union {
    uint8_t signed_msg[PQC_CH_LEN + PQC_SH_SIGNED_LEN];   /* Msg1 || Msg2[0:1592] = 2452 B */
    struct {
        uint8_t ek[PQC_EK_LEN];
        uint8_t dk[PQC_DK_LEN];
    } kp;
} s_scratch;

static const char *const s_steps[] = {
    [PQC_OK] = "ok", [PQC_E_SH_LENGTH] = "sh_length", [PQC_E_SH_HEADER] = "sh_header",
    [PQC_E_SERVER_SIG] = "server_sig", [PQC_E_DECAPS] = "decaps",
    [PQC_E_SF_LENGTH] = "sf_length", [PQC_E_SF_HEADER] = "sf_header",
    [PQC_E_SF_SESSION] = "sf_session", [PQC_E_SERVER_FINISHED] = "server_finished",
    [PQC_E_REC_HEADER] = "rec_header", [PQC_E_REC_SEQ] = "rec_seq", [PQC_E_REC_AUTH] = "rec_auth",
    [PQC_E_REC_TOO_BIG] = "rec_too_big", [PQC_E_STATE] = "state", [PQC_E_ARG] = "arg",
    [PQC_E_RNG] = "rng", [PQC_E_CRYPTO] = "crypto", [PQC_E_KEYGEN] = "keygen",
};

const char *pqc_err_step(pqc_err_t e)
{
    return ((unsigned)e < sizeof s_steps / sizeof s_steps[0] && s_steps[e]) ? s_steps[e] : "?";
}

static void put_header(uint8_t *p, uint8_t type)
{
    p[0] = 'S'; p[1] = 'I'; p[2] = 'O'; p[3] = 'T';
    p[4] = 0x01;   /* proto_ver */
    p[5] = type;
    p[6] = 0x00;   /* flags */
    p[7] = 0x00;   /* reserved */
}

static bool header_ok(const uint8_t *p, uint8_t type)
{
    return p[0] == 'S' && p[1] == 'I' && p[2] == 'O' && p[3] == 'T' && p[4] == 0x01 &&
           p[5] == type && p[6] == 0 && p[7] == 0;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint64_t get_be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void fail(pqc_session_t *s)
{
    pqc_session_wipe(s);
    s->state = PQC_ST_FAILED;
}

/* RFC 5869 Expand with SHA-256, any okm_len <= 255*32. */
static int hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    uint8_t t[32];
    uint8_t buf[64];
    size_t done = 0;
    size_t tlen = 0;
    if (info_len + 1 > sizeof buf || okm_len > 255 * 32) {
        return -1;
    }
    memcpy(buf, info, info_len);
    for (uint8_t i = 1; done < okm_len; i++) {
        buf[info_len] = i;
        if (pqc_hmac_sha256(prk, 32, t, tlen, buf, info_len + 1, t) != 0) {
            pqc_zeroize(t, sizeof t);
            return -1;
        }
        tlen = 32;
        size_t n = okm_len - done < 32 ? okm_len - done : 32;
        memcpy(okm + done, t, n);
        done += n;
    }
    pqc_zeroize(t, sizeof t);
    return 0;
}

pqc_err_t pqc_derive_static(const uint8_t seed64[PQC_SEED64_LEN], uint8_t *ek_static,
                            uint8_t *device_id)
{
    if (seed64 == NULL) {
        return PQC_E_ARG;
    }
    pqc_err_t rc = PQC_OK;
    if (siot_mlkem512_keypair_derand(s_scratch.kp.ek, s_scratch.kp.dk, seed64) != 0) {
        rc = PQC_E_KEYGEN;
    } else {
        if (device_id) {
            uint8_t h[32];
            if (pqc_sha256_2((const uint8_t *)PQC_LABEL_DEVID, sizeof(PQC_LABEL_DEVID) - 1,
                             s_scratch.kp.ek, PQC_EK_LEN, h) != 0) {
                rc = PQC_E_CRYPTO;
            } else {
                memcpy(device_id, h, PQC_DEVICE_ID_LEN);
            }
        }
        if (rc == PQC_OK && ek_static) {
            memcpy(ek_static, s_scratch.kp.ek, PQC_EK_LEN);
        }
    }
    pqc_zeroize(&s_scratch, sizeof s_scratch);
    return rc;
}

static int default_rng(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return pqc_random(out, len);
}

pqc_err_t pqc_client_hello(pqc_session_t *s, const uint8_t device_id[PQC_DEVICE_ID_LEN],
                           uint32_t fw_version, pqc_rng_fn rng, void *rng_ctx,
                           uint8_t msg1_out[PQC_CH_LEN])
{
    if (!s || !device_id || !msg1_out) {
        return PQC_E_ARG;
    }
    pqc_session_wipe(s);
    if (!rng) {
        rng = default_rng;
    }
    uint8_t eph_seed[PQC_SEED64_LEN];
    uint8_t *m = s->msg1;

    put_header(m, PQC_T_CLIENT_HELLO);
    memcpy(m + 8, device_id, PQC_DEVICE_ID_LEN);
    put_be32(m + 24, fw_version);
    /* RNG call 1: ephemeral seed (same as a randomized keypair, but reproducible in tests). */
    if (rng(rng_ctx, eph_seed, sizeof eph_seed) != 0) {
        pqc_zeroize(eph_seed, sizeof eph_seed);
        fail(s);
        return PQC_E_RNG;
    }
    int k = siot_mlkem512_keypair_derand(m + 60, s->dk_eph, eph_seed);
    pqc_zeroize(eph_seed, sizeof eph_seed);
    if (k != 0) {
        fail(s);
        return PQC_E_KEYGEN;
    }
    /* RNG call 2: nonce_c. */
    if (rng(rng_ctx, m + 28, PQC_NONCE_LEN) != 0) {
        fail(s);
        return PQC_E_RNG;
    }
    memcpy(s->device_id, device_id, PQC_DEVICE_ID_LEN);
    memcpy(msg1_out, m, PQC_CH_LEN);
    s->state = PQC_ST_HELLO_SENT;
    return PQC_OK;
}

pqc_err_t pqc_client_server_hello(pqc_session_t *s, const uint8_t *msg2, size_t msg2_len,
                                  const uint8_t seed64[PQC_SEED64_LEN],
                                  const uint8_t server_pk[PQC_MLDSA_PK_LEN],
                                  uint8_t msg3_out[PQC_FIN_LEN])
{
    if (!s || !msg2 || !seed64 || !server_pk || !msg3_out) {
        return PQC_E_ARG;
    }
    if (s->state != PQC_ST_HELLO_SENT) {
        return PQC_E_STATE;
    }
    /* 1. length, header */
    if (msg2_len != PQC_SH_LEN) {
        fail(s);
        return PQC_E_SH_LENGTH;
    }
    if (!header_ok(msg2, PQC_T_SERVER_HELLO)) {
        fail(s);
        return PQC_E_SH_HEADER;
    }
    /* 2. server signature over Msg1 || Msg2[0:1592] (pure ML-DSA-44 with ctx). */
    memcpy(s_scratch.signed_msg, s->msg1, PQC_CH_LEN);
    memcpy(s_scratch.signed_msg + PQC_CH_LEN, msg2, PQC_SH_SIGNED_LEN);
    int v = siot_mldsa44_verify(msg2 + PQC_SH_SIGNED_LEN, s_scratch.signed_msg,
                                PQC_CH_LEN + PQC_SH_SIGNED_LEN,
                                (const uint8_t *)PQC_CTX_HS_SERVER, sizeof(PQC_CTX_HS_SERVER) - 1,
                                server_pk);
    pqc_zeroize(&s_scratch, sizeof s_scratch);
    if (v != 0) {
        fail(s);
        return PQC_E_SERVER_SIG;
    }

    /* 3. decapsulate both; rebuild dk_static from the seed and wipe it right after. */
    uint8_t ikm[64];   /* ss_s || ss_e */
    pqc_err_t rc = PQC_OK;
    if (siot_mlkem512_keypair_derand(s_scratch.kp.ek, s_scratch.kp.dk, seed64) != 0 ||
        siot_mlkem512_dec(ikm, msg2 + 56, s_scratch.kp.dk) != 0 ||
        siot_mlkem512_dec(ikm + 32, msg2 + 824, s->dk_eph) != 0) {
        rc = PQC_E_DECAPS;
    }
    pqc_zeroize(&s_scratch, sizeof s_scratch);
    pqc_zeroize(s->dk_eph, sizeof s->dk_eph);
    if (rc != PQC_OK) {
        pqc_zeroize(ikm, sizeof ikm);
        fail(s);
        return rc;
    }

    /* Key schedule. TH = SHA-256(Msg1 || Msg2); PRK = HMAC(TH, ss_s||ss_e); OKM = Expand(PRK, label, 152). */
    uint8_t prk[32], okm[KS_LEN], k_cf[32], mac[32];
    if (pqc_sha256_2(s->msg1, PQC_CH_LEN, msg2, PQC_SH_LEN, s->th) != 0 ||
        pqc_hmac_sha256(s->th, 32, ikm, sizeof ikm, NULL, 0, prk) != 0 ||
        hkdf_expand(prk, (const uint8_t *)PQC_LABEL_HS_KEYS, sizeof(PQC_LABEL_HS_KEYS) - 1, okm,
                    KS_LEN) != 0) {
        rc = PQC_E_CRYPTO;
    } else {
        memcpy(s->k_c2s, okm + 0, 32);
        memcpy(s->k_s2c, okm + 32, 32);
        memcpy(s->iv_c2s, okm + 64, 12);
        memcpy(s->iv_s2c, okm + 76, 12);
        memcpy(k_cf, okm + 88, 32);
        memcpy(s->k_sf, okm + 120, 32);
        memcpy(s->session_id, msg2 + 8, PQC_SID_LEN);
#ifdef PQC_SESSION_TEST_HOOKS
        memcpy(s->dbg_ss_s, ikm, 32);
        memcpy(s->dbg_ss_e, ikm + 32, 32);
        memcpy(s->dbg_prk, prk, 32);
        memcpy(s->dbg_okm, okm, KS_LEN);
        memcpy(s->dbg_k_cf, k_cf, 32);
#endif
        /* Msg3 = header || session_id || HMAC(k_cf, "client finished" || TH) */
        if (pqc_hmac_sha256(k_cf, 32, (const uint8_t *)PQC_LBL_CF, sizeof(PQC_LBL_CF) - 1,
                            s->th, 32, mac) != 0) {
            rc = PQC_E_CRYPTO;
        } else {
            put_header(msg3_out, PQC_T_CLIENT_FINISHED);
            memcpy(msg3_out + 8, s->session_id, PQC_SID_LEN);
            memcpy(msg3_out + 24, mac, 32);
        }
    }
    pqc_zeroize(ikm, sizeof ikm);
    pqc_zeroize(prk, sizeof prk);
    pqc_zeroize(okm, sizeof okm);
    pqc_zeroize(k_cf, sizeof k_cf);
    pqc_zeroize(mac, sizeof mac);
    if (rc != PQC_OK) {
        fail(s);
        return rc;
    }
    s->state = PQC_ST_FINISHED_SENT;
    return PQC_OK;
}

pqc_err_t pqc_client_server_finished(pqc_session_t *s, const uint8_t *msg4, size_t msg4_len)
{
    if (!s || !msg4) {
        return PQC_E_ARG;
    }
    if (s->state != PQC_ST_FINISHED_SENT) {
        return PQC_E_STATE;
    }
    if (msg4_len != PQC_FIN_LEN) {
        fail(s);
        return PQC_E_SF_LENGTH;
    }
    if (!header_ok(msg4, PQC_T_SERVER_FINISHED)) {
        fail(s);
        return PQC_E_SF_HEADER;
    }
    if (pqc_ct_compare(msg4 + 8, s->session_id, PQC_SID_LEN) != 0) {
        fail(s);
        return PQC_E_SF_SESSION;
    }
    uint8_t mac[32];
    if (pqc_hmac_sha256(s->k_sf, 32, (const uint8_t *)PQC_LBL_SF, sizeof(PQC_LBL_SF) - 1, s->th,
                        32, mac) != 0) {
        fail(s);
        return PQC_E_CRYPTO;
    }
    int bad = pqc_ct_compare(msg4 + 24, mac, 32);
    pqc_zeroize(mac, sizeof mac);
    pqc_zeroize(s->k_sf, sizeof s->k_sf);
    if (bad) {
        fail(s);
        return PQC_E_SERVER_FINISHED;
    }
    s->send_seq = 0;
    s->recv_seq = 0;
    s->state = PQC_ST_OPEN;
    return PQC_OK;
}

static bool known_type(uint8_t t)
{
    switch (t) {
    case PQC_R_CTRL_REQ: case PQC_R_CTRL_RESP: case PQC_R_MANIFEST: case PQC_R_FW_CHUNK:
    case PQC_R_FW_END: case PQC_R_ATTEST_CHAL: case PQC_R_ATTEST_RESP: case PQC_R_CLOSE:
        return true;
    default:
        return false;
    }
}

static void make_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12])
{
    uint8_t s8[8];
    put_be64(s8, seq);
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] ^= s8[i];
    }
}

static void make_aad(const pqc_session_t *s, uint8_t dir, const uint8_t hdr[PQC_REC_HDR_LEN],
                     uint8_t aad[PQC_SID_LEN + 1 + PQC_REC_HDR_LEN])
{
    memcpy(aad, s->session_id, PQC_SID_LEN);
    aad[PQC_SID_LEN] = dir;
    memcpy(aad + PQC_SID_LEN + 1, hdr, PQC_REC_HDR_LEN);
}

#define SESSION_MAX_RECORDS (1ULL << 32)

pqc_err_t pqc_record_seal(pqc_session_t *s, uint8_t rec_type, const uint8_t *pt, size_t len,
                          uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!s || !out || !out_len || (len && !pt)) {
        return PQC_E_ARG;
    }
    if (s->state != PQC_ST_OPEN) {
        return PQC_E_STATE;
    }
    if (len > PQC_REC_MAX_PLAIN || !known_type(rec_type) || s->send_seq >= SESSION_MAX_RECORDS) {
        return PQC_E_ARG;
    }
    if (out_cap < len + PQC_REC_OVERHEAD) {
        return PQC_E_REC_TOO_BIG;
    }
    uint8_t *hdr = out;
    hdr[0] = rec_type;
    hdr[1] = 0;
    hdr[2] = (uint8_t)(len >> 8);
    hdr[3] = (uint8_t)len;
    put_be64(hdr + 4, s->send_seq);
    uint8_t nonce[12], aad[PQC_SID_LEN + 1 + PQC_REC_HDR_LEN];
    make_nonce(s->iv_c2s, s->send_seq, nonce);
    make_aad(s, 0x01, hdr, aad);
    if (pqc_aes256gcm_seal(s->k_c2s, nonce, aad, sizeof aad, pt, len, out + PQC_REC_HDR_LEN,
                           out + PQC_REC_HDR_LEN + len) != 0) {
        return PQC_E_CRYPTO;
    }
    s->send_seq++;
    *out_len = len + PQC_REC_OVERHEAD;
    return PQC_OK;
}

pqc_err_t pqc_record_peek(const pqc_session_t *s, const uint8_t hdr[PQC_REC_HDR_LEN],
                          uint8_t *rec_type, size_t *len)
{
    if (!s || !hdr) {
        return PQC_E_ARG;
    }
    if (s->state != PQC_ST_OPEN) {
        return PQC_E_STATE;
    }
    size_t l = ((size_t)hdr[2] << 8) | hdr[3];
    if (hdr[1] != 0 || l > PQC_REC_MAX_PLAIN || !known_type(hdr[0])) {
        return PQC_E_REC_HEADER;
    }
    if (get_be64(hdr + 4) != s->recv_seq) {
        return PQC_E_REC_SEQ;
    }
    if (rec_type) *rec_type = hdr[0];
    if (len) *len = l;
    return PQC_OK;
}

pqc_err_t pqc_record_open(pqc_session_t *s, const uint8_t *rec, size_t rec_len,
                          uint8_t *rec_type, uint8_t *pt, size_t pt_cap, size_t *pt_len)
{
    if (!s || !rec || !pt_len) {
        return PQC_E_ARG;
    }
    if (rec_len < PQC_REC_OVERHEAD) {
        fail(s);
        return PQC_E_REC_HEADER;
    }
    uint8_t t;
    size_t l;
    pqc_err_t rc = pqc_record_peek(s, rec, &t, &l);
    if (rc == PQC_OK && rec_len != l + PQC_REC_OVERHEAD) {
        rc = PQC_E_REC_HEADER;
    }
    if (rc == PQC_OK && l > pt_cap) {
        rc = PQC_E_REC_TOO_BIG;
    }
    if (rc != PQC_OK) {
        if (rc != PQC_E_STATE) fail(s);
        return rc;
    }
    uint8_t nonce[12], aad[PQC_SID_LEN + 1 + PQC_REC_HDR_LEN];
    make_nonce(s->iv_s2c, s->recv_seq, nonce);
    make_aad(s, 0x02, rec, aad);
    if (pqc_aes256gcm_open(s->k_s2c, nonce, aad, sizeof aad, rec + PQC_REC_HDR_LEN, l,
                           rec + PQC_REC_HDR_LEN + l, pt) != 0) {
        if (l) pqc_zeroize(pt, l);
        fail(s);
        return PQC_E_REC_AUTH;
    }
    s->recv_seq++;
    if (s->recv_seq >= SESSION_MAX_RECORDS) {
        fail(s);
        return PQC_E_REC_SEQ;
    }
    if (rec_type) *rec_type = t;
    *pt_len = l;
    return PQC_OK;
}

int pqc_parse_alert(const uint8_t *msg, size_t len)
{
    if (msg && len == PQC_ALERT_LEN && header_ok(msg, PQC_T_ALERT) && msg[24] != 0) {
        return msg[24];
    }
    return 0;
}

void pqc_session_wipe(pqc_session_t *s)
{
    if (s) {
        pqc_zeroize(s, sizeof *s);
        s->state = PQC_ST_IDLE;
    }
}

void pqc_session_id_hex(const pqc_session_t *s, char out[2 * PQC_SID_LEN + 1])
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < PQC_SID_LEN; i++) {
        out[2 * i] = hx[s->session_id[i] >> 4];
        out[2 * i + 1] = hx[s->session_id[i] & 15];
    }
    out[2 * PQC_SID_LEN] = 0;
}

int pqc_ct_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= (uint8_t)(a[i] ^ b[i]);
    }
    return acc != 0;
}
