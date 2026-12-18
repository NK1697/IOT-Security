/* Host test for Track A3/A4: session + manifest vectors through the portable core. */
#include <stdio.h>
#include "pqc_vectors_test.h"

static void out(void *c, const char *line) { (void)c; printf("  %s\n", line); }

int main(void)
{
    int f = pqc_vt_session(out, NULL);
    f += pqc_vt_manifest(out, NULL);
    printf(f ? "PQC SESSION/MANIFEST HOST TEST FAILED (%d)\n" : "PQC SESSION/MANIFEST HOST TEST PASSED\n", f);
    return f ? 1 : 0;
}
