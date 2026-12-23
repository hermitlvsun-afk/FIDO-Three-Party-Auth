#include "biometric.h"
#include "webauthn.h"
#include <assert.h>
#include <stdio.h>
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
    assert(!respond(t, rp, s->site->pk, &delivered, tb, false, feature, &reply));
    assert(!respond(t, "other.org", s->site->pk, &delivered, tb, true, feature, &reply));
    assert(respond(t, rp, s->site->pk, &delivered, tb, true, feature, &reply));
    return reply;
}

static void feature_encoding(void) {
    uint8_t ref[64] = {0}, probe[64] = {0};
    bio_set(ref, 0, 1);
    bio_set(ref, 1, 0);
    bio_set(ref, 7, 1);
    bio_set(ref, 8, 1);
    bio_set(ref, 511, 1);
    assert(ref[0] == 0x81 && ref[1] == 0x80 && ref[63] == 0x01);
    assert(bio_distance(ref, ref) == 0);
    assert(bio_distance(ref, probe) == 4);
    bio_set(probe, 0, 1);
    bio_set(probe, 8, 1);
    assert(bio_distance(ref, probe) == 2);
    for (size_t i = 0; i < sizeof ref; ++i) probe[i] = (uint8_t)~ref[i];
    assert(bio_distance(ref, probe) == 512);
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
    clear_server(&s);
    puts(dual ? "Two-factor WebAuthn passed" : "Single-factor WebAuthn passed");
}

int main(void) {
    assert(sodium_init() >= 0);
    OQS_init();
    feature_encoding();
    exercise(false);
    exercise(true);
    OQS_destroy();
}
