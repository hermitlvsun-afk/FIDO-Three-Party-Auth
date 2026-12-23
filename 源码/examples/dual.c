#include "fido.h"
#include <stdio.h>

static bool mock_touch(void *ctx, const char *name, bool reg) {
    (void)ctx; (void)name; (void)reg;
    return true;
}

int main(void) {
    FidoStatus rc = fido_init();
    if (rc != FIDO_OK) {
        fprintf(stderr, "init: status=%d\n", (int)rc);
        return 1;
    }
    uint8_t fp[32], tb[32] = {1};
    const char *rp = "example.org", *pin = "123456";
    Device *d = device_issue(mock_touch, NULL, fp);
    Server *s = server_new(rp, true, 150);
    if (!d || !s) {
        fprintf(stderr, "%s failed\n", d ? "server_new" : "device_issue");
        device_free(d);
        server_free(s);
        return 1;
    }
    uint8_t ref[64] = {0}, probe[64] = {1};
    const char *stage = "provision";
    rc = provision(d, fp, pin);
    if (rc == FIDO_OK) {
        stage = "register";
        rc = transact(s, d, rp, pin, tb, 32, true, ref, sizeof ref, NULL);
    }
    if (rc == FIDO_OK) {
        stage = "login";
        rc = transact(s, d, rp, pin, tb, 32, false, probe, sizeof probe, NULL);
    }
    if (rc == FIDO_OK) puts("status=0");
    else fprintf(stderr, "%s: status=%d\n", stage, (int)rc);
    device_free(d);
    server_free(s);
    return rc == FIDO_OK ? 0 : 1;
}
