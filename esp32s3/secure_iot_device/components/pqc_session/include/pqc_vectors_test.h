/* pqc_vectors_test.h - runs the Track B4/B2 interop vectors through the A3/A4 code.
 * Portable: the host test links it with test/host_crypto.c, the firmware self test with
 * pqc_crypto_psa.c (so PSA AES-GCM/HMAC/ECDSA are checked against the same bytes).
 * Each returns the number of failures; log gets one line per failure plus a summary. */
#ifndef PQC_VECTORS_TEST_H
#define PQC_VECTORS_TEST_H
#ifdef __cplusplus
extern "C" {
#endif
typedef void (*pqc_vt_log_fn)(void *ctx, const char *line);
int pqc_vt_session(pqc_vt_log_fn log, void *ctx);    /* pqc_session_vectors.h (82867c93...) */
int pqc_vt_manifest(pqc_vt_log_fn log, void *ctx);   /* manifest_vectors.h   (c8395d03...) */
#ifdef __cplusplus
}
#endif
#endif
