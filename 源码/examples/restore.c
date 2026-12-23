/* In-memory API demonstration. No keys or snapshots are written to disk. */
#include "fido.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool confirm(void *ctx, const char *rp, bool enroll) {
    (void)enroll;
    return *(const bool *)ctx &&
           (!strcmp(rp, FIDO_SETUP_CONTEXT) || !strcmp(rp, "example.org"));
}

static size_t relay(void *ctx, MessageKind kind, const uint8_t *send,
                    uint8_t *receive, size_t length) {
    (void)kind;
    *(size_t *)ctx += length;
    memcpy(receive, send, length);
    return length;
}

#define CHECK(call) do { \
    FidoStatus rc = (call); \
    if (rc != FIDO_OK) { \
        fprintf(stderr, "line %d: status=%d\n", __LINE__, (int)rc); \
        goto done; \
    } \
} while (0)

int main(void) {
    if (fido_init() != FIDO_OK) return 1;
    const char *rp = "example.org", *pin = "123456";
    bool present = true;  /* Simulated confirmation for this demo only. */
    size_t bytes = 0;
    uint8_t fp[32], tb[32] = {1}, dk[32], sk[32];
    const uint64_t dg = 1, sg = 1;  /* Single save, independent versions. */
    FILE *rng = fopen("/dev/urandom", "rb");
    if (!rng) return 1;
    bool ready = fread(dk, 1, 32, rng) == 32 && fread(sk, 1, 32, rng) == 32;
    fclose(rng);
    if (!ready) return 1;

    int result = 1;
    size_t dn = device_blob_size(), sn = server_blob_size();
    uint8_t *db = malloc(dn), *sb = malloc(sn);
    Device *d = device_issue(confirm, &present, fp);
    Server *s = server_new(rp, false, 150);
    if (!db || !sb || !d || !s) goto done;
    CHECK(device_transport(d, relay, &bytes));
    CHECK(provision(d, fp, pin));
    bytes = 0;
    CHECK(transact(s, d, rp, pin, tb, 32, true, NULL, 0, NULL));
    printf("register_bytes=%zu\n", bytes);

    CHECK(device_save(d, dk, dg, db, dn));
    CHECK(server_save(s, sk, sg, sb, sn));
    device_free(d);
    server_free(s);
    d = device_new(confirm, &present);
    s = server_new(rp, false, 150);
    if (!d || !s) goto done;
    CHECK(device_load(d, dk, dg, db, dn));
    CHECK(server_load(s, sk, sg, sb, sn));
    CHECK(device_transport(d, relay, &bytes));

    bytes = 0;
    tb[0] = 2;  /* Simulate a new connection. */
    CHECK(transact(s, d, rp, pin, tb, 32, false, NULL, 0, NULL));
    printf("login_bytes=%zu\nrestore: status=0\n", bytes);
    result = 0;
done:
    device_free(d);
    server_free(s);
    free(db);
    free(sb);
    return result;
}
