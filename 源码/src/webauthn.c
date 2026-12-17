/* Device credential registration and verification with optional biometric matching. */
#include "webauthn.h"
#include <time.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <string.h>

#define KYBER_NAME(n, op) OQS_KEM_kyber_ ## n ## _ ## op
#define KYBER_SELECT(n, op) KYBER_NAME(n, op)
#define KYBER(op) KYBER_SELECT(FIDO_KYBER, op)
#define keygen KYBER(keypair)
#define encaps KYBER(encaps)
#define decaps KYBER(decaps)
_Static_assert(PK == KYBER(length_public_key) &&
               SK == KYBER(length_secret_key) &&
               CT == KYBER(length_ciphertext) &&
               32 == KYBER(length_shared_secret), "Kyber sizes");

static bool equal(const byte *a, const byte *b) {
    return sodium_memcmp(a, b, 32) == 0;
}

static void rp_hash(byte out[32], const char *rp) {
    crypto_generichash(out, 32, (const byte *)rp, strlen(rp), NULL, 0);
}

bool init_server(Server *s, const char *rp, bool dual, unsigned threshold) {
    if (!*rp || threshold > 512) return false;
    *s = (Server){.dual=dual, .threshold=threshold};
    rp_hash(s->rp, rp);
    return !dual || keygen(s->pk, s->sk) == OQS_SUCCESS;
}

bool begin(Server *s, Session *session, const byte tb[32], bool enroll) {
    if (s->registered == enroll || session->pending) return false;
    *session = (Session){.owner=s};
    Challenge *c = &session->challenge;
    c->dual = s->dual;
    c->enroll = enroll;
    memcpy(c->rp, s->rp, 32);
    memcpy(session->tb, tb, 32);
    randombytes_buf(c->ch, 32);
    if (enroll) randombytes_buf(c->uid, 32);
    else {
        memcpy(c->uid, s->uid, 32);
        if (encaps(c->phi, session->key, s->device_pk)) return false;
        if (s->dual) randombytes_buf(c->nonce, 32);
    }
    session->pending = true;
    return true;
}

static void mac(byte tag[32], const byte key[32], const Response *r, const Challenge *c) {
    byte msg[74];
    crypto_generichash_state hash;
    crypto_generichash_init(&hash, NULL, 0, 32);
    crypto_generichash_update(&hash, r->data, 64);
    crypto_generichash_update(&hash, c->phi, CT);
    crypto_generichash_final(&hash, msg+42, 32);
    memcpy(msg, r->ad, 42);
    crypto_auth_hmacsha256(tag, msg, sizeof msg, key);
}

/* Token to client: one-time KEM ciphertext and blinded mask. */
typedef struct { byte phi[CT], blind[BIO]; } Delivery;

static bool token_reply(Authenticator *t, const Challenge *c, const byte ot_pk[PK],
                        Response *r, Delivery *delivery) {
    if (c->enroll) {
        if (t->registered || keygen(r->proof, t->sk)) return false;
        memcpy(t->rp, c->rp, 32);
        memcpy(t->uid, c->uid, 32);
        randombytes_buf(t->cid, 32);
        t->dual = c->dual;
        if (t->dual) randombytes_buf(t->mask, BIO);
        t->registered = true;
    } else {
        if (!t->registered || t->dual != c->dual || !equal(t->rp,c->rp) ||
            !equal(t->uid,c->uid) || t->count == UINT64_MAX) return false;
        t->count++;
    }
    memcpy(r->cid, t->cid, 32);
    memcpy(r->uid, t->uid, 32);
    memcpy(r->ad, t->rp, 32);
    for (int i = 0; i < 8; i++) r->ad[39-i] = (byte)(t->count >> (8*i));
    r->ad[40] = 1; /* UP=true, UV=false */
    byte key[32];
    if (!c->enroll) {
        if (decaps(key, c->phi, t->sk)) return false;
        mac(r->proof, key, r, c);
        sodium_memzero(key, 32);
    }
    if (c->dual) {
        if (encaps(delivery->phi, key, ot_pk)) return false;
        crypto_generichash(delivery->blind, BIO, NULL, 0, key, 32);
        for (int i = 0; i < BIO; i++) delivery->blind[i] ^= t->mask[i];
        sodium_memzero(key, 32);
    }
    return true;
}

static void context(byte out[96], const Response *r) {
    memcpy(out, r->ad, 32);
    memcpy(out+32, r->uid, 32);
    memcpy(out+64, r->cid, 32);
}

bool respond(Authenticator *t, const char *rp, const byte server_pk[PK], const Challenge *c,
             const byte tb[32], bool present, const byte *feature, Response *r) {
    return respond_authorized(t, rp, server_pk, c, tb, present, feature, r, NULL, NULL, NULL);
}

bool respond_authorized(Authenticator *t, const char *rp, const byte server_pk[PK], const Challenge *c,
             const byte tb[32], bool present, const byte *feature, Response *r, Authorize authorize, void *ctx, uint64_t *token_ns) {
    byte expected[32], ot_pk[PK] = {0}, ot_sk[SK], key[32], plain[96], aad[96];
    Delivery delivery;
    rp_hash(expected, rp);
    if (!present || !equal(expected, c->rp) || c->dual != (feature != NULL)) return false;
    *r = (Response){.dual=c->dual};
    memcpy(r->data, c->ch, 32);
    memcpy(r->data+32, tb, 32);
    if (c->dual && keygen(ot_pk, ot_sk)) return false;
    if (authorize) {
        /* Version, operation, mode, UP, RP, account, challenge, channel, KEM fields. */
        byte command[4+5*32+2*PK+CT] = {1, c->enroll, c->dual, present};
        size_t len = 4;
        memcpy(command+len, c->rp, 32);
        len += 32;
        memcpy(command+len, c->uid, 32);
        len += 32;
        memcpy(command+len, r->data, 64);
        len += 64;
        if (!c->enroll) {
            memcpy(command+len, c->phi, CT);
            len += CT;
        }
        if (c->dual) {
            memcpy(command+len, c->nonce, 32);
            len += 32;
            memcpy(command+len, ot_pk, PK);
            len += PK;
            memcpy(command+len, server_pk, PK);
            len += PK;
        }
        if (!authorize(ctx, command, len)) {
            sodium_memzero(ot_sk, SK);
            return false;
        }
    }
    uint64_t start = token_ns ? clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) : 0;
    bool ok = token_reply(t, c, ot_pk, r, &delivery);
    if (token_ns) *token_ns += clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
    if (ok && c->dual) {
        ok = !decaps(key, delivery.phi, ot_sk);
        if (ok) {
            memcpy(plain, c->nonce, 32);
            crypto_generichash(plain+32, BIO, NULL, 0, key, 32);
            for (int i = 0; i < BIO; i++) plain[32+i] ^= delivery.blind[i] ^ feature[i];
            context(aad, r);
            randombytes_buf(r->box+CT, 24);
            ok = !encaps(r->box, key, server_pk) &&
                !crypto_aead_xchacha20poly1305_ietf_encrypt(r->box+CT+24, NULL,
                    plain, sizeof plain, aad, sizeof aad, NULL, r->box+CT, key);
        }
    }
    sodium_memzero(ot_sk, SK);
    sodium_memzero(key, 32);
    sodium_memzero(plain, sizeof plain);
    return ok;
}

static bool open_box(const Server *s, const byte box[BOX], const byte aad[96], byte out[96]) {
    byte key[32];
    bool ok = !decaps(key, box, s->sk) &&
        !crypto_aead_xchacha20poly1305_ietf_decrypt(out, NULL, NULL, box+CT+24,
            112, aad, 96, box+CT, key);
    sodium_memzero(key, 32);
    return ok;
}

static bool biometric(const Server *s, const Challenge *c, const Response *r) {
    byte sample[96], reference[96], aad[96];
    context(aad, r);
    bool ok = open_box(s, r->box, aad, sample) && equal(sample, c->nonce);
    if (ok && !c->enroll) {
        ok = open_box(s, s->reference, aad, reference);
        if (ok) {
            unsigned distance = 0;
            for (int i = 32; i < 96; i++)
                distance += __builtin_popcount(sample[i] ^ reference[i]);
            ok = distance <= s->threshold;
        }
    }
    sodium_memzero(sample, 96);
    sodium_memzero(reference, 96);
    return ok;
}

bool verify(Server *s, Session *session, const Response *r) {
    if (!session->pending || session->owner != s) return false;
    session->pending = false;
    const Challenge *c = &session->challenge;
    uint64_t n = 0;
    for (int i = 32; i < 40; i++) n = (n << 8) | r->ad[i];
    bool ok = s->registered != c->enroll && s->dual == r->dual &&
        equal(r->data,c->ch) && equal(r->data+32,session->tb) &&
        equal(r->uid,c->uid) && equal(r->ad,s->rp) && r->ad[40] == 1 && !r->ad[41];
    if (c->enroll) ok = ok && n == 0;
    else {
        byte tag[32];
        mac(tag, session->key, r, c);
        ok = ok && n > s->count && equal(s->cid,r->cid) && equal(tag,r->proof);
    }
    sodium_memzero(session->key, 32);
    if (!ok || (s->dual && !biometric(s,c,r))) return false;
    if (c->enroll) {
        memcpy(s->uid, r->uid, 32);
        memcpy(s->cid, r->cid, 32);
        memcpy(s->device_pk, r->proof, PK);
        if (s->dual) memcpy(s->reference, r->box, BOX);
        s->registered = true;
    }
    s->count = n;
    return true;
}
