#include "webauthn.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <string.h>

static const char rp[] = "example.org";

static Response exchange(Server *s, Authenticator *t, Session *session, const byte *feature) {
    byte tb[32];
    randombytes_buf(tb, 32);
    assert(begin(s, session, tb, !s->registered));
    Challenge delivered = session->challenge;
    Response reply;
    assert(!respond(t, rp, s->pk, &delivered, tb, false, feature, &reply));
    assert(!respond(t, "other.org", s->pk, &delivered, tb, true, feature, &reply));
    assert(respond(t, rp, s->pk, &delivered, tb, true, feature, &reply));
    return reply;
}

static void exercise(bool dual) {
    Server s;
    Authenticator t = {0};
    Session a = {0}, b = {0};
    byte bits[BIO] = {0};
    const byte *sample = dual ? bits : NULL;
    assert(init_server(&s, rp, dual, 150));
    Response r = exchange(&s, &t, &a, sample);
    assert(verify(&s, &a, &r));
    r = exchange(&s, &t, &a, sample);
    assert(verify(&s, &a, &r));
    assert(!verify(&s, &a, &r));
    r = exchange(&s, &t, &a, sample);
    r.proof[0] ^= 1;
    assert(!verify(&s, &a, &r));
    r = exchange(&s, &t, &a, sample);
    r.data[32] ^= 1;
    assert(!verify(&s, &a, &r));
    assert(s.count == 1);
    if (dual) {
        memset(bits, 255, 18);
        bits[18] = 63;
        r = exchange(&s, &t, &a, bits);
        assert(verify(&s, &a, &r));
        bits[18] = 127;
        r = exchange(&s, &t, &a, bits);
        assert(!verify(&s, &a, &r));
        memset(bits, 0, BIO);
        r = exchange(&s, &t, &a, bits);
        Response other = exchange(&s, &t, &b, bits);
        memcpy(other.box, r.box, BOX);
        assert(!verify(&s, &b, &other));
        assert(verify(&s, &a, &r));
        r = exchange(&s, &t, &a, bits);
        r.dual = false;
        assert(!verify(&s, &a, &r));
        r = exchange(&s, &t, &a, bits);
        r.box[BOX-1] ^= 1;
        assert(!verify(&s, &a, &r));
    }
    puts(dual ? "Two-factor WebAuthn passed" : "Single-factor WebAuthn passed");
}

static void lfw(void) {
    const char *deps = getenv("DEPS");
    if (!deps) deps = "../../realization_2famcms";
    char path[4096];
    snprintf(path, sizeof path, "%s/liboqs/my_code_for_2faake/expect_all_CASIA.txt", deps);
    FILE *mean = fopen(path, "r");
    snprintf(path, sizeof path, "%s/liboqs/my_code_for_2faake/datasets_npy/lfw_features.txt", deps);
    FILE *data = fopen(path, "r");
    assert(mean && data);
    double threshold[512], sum[512] = {0};
    byte enrollment[BIO] = {0}, sample[BIO] = {0};
    for (int i = 0; i < 512; i++) assert(fscanf(mean,"%lf",&threshold[i]) == 1);
    int users, n, width;
    assert(fscanf(data,"%d",&users) == 1);
    do {
        assert(users-- > 0 && fscanf(data,"%d%d",&n,&width) == 2 && width == 512 && n >= 0);
        if (n < 5)
            for (int i = 0; i < n*width; i++) assert(fscanf(data,"%*lf") != EOF);
    } while (n < 5);
    for (int j = 0; j < 5; j++) {
        for (int i = 0; i < 512; i++) {
            double x;
            assert(fscanf(data,"%lf",&x) == 1);
            if (j < 4) sum[i] += x;
            else {
                enrollment[i/8] |= (sum[i]/4 > threshold[i]) << (7-i%8);
                sample[i/8] |= (x > threshold[i]) << (7-i%8);
            }
        }
    }
    fclose(mean);
    fclose(data);
    Server s;
    Authenticator t = {0};
    Session session = {0};
    assert(init_server(&s, rp, true, 150));
    Response r = exchange(&s, &t, &session, enrollment);
    assert(verify(&s, &session, &r));
    r = exchange(&s, &t, &session, sample);
    assert(verify(&s, &session, &r));
    puts("LFW enrollment (4) and held-out authentication (1) passed");
}

int main(void) {
    assert(sodium_init() >= 0);
    OQS_init();
    exercise(false);
    exercise(true);
    lfw();
    OQS_destroy();
}
