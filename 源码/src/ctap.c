/* Client-token PIN setup, CPace binding and command authorization. */
#include "ctap.h"
#include <CoreFoundation/CoreFoundation.h>
#include <CommonCrypto/CommonCryptor.h>
#include <sodium.h>
#include <string.h>

/* OpenSSL 3 libcrypto ABI. This local distribution ships no development headers. */
typedef struct ec_group_st EC_GROUP;
typedef struct ec_point_st EC_POINT;
extern EC_KEY *EC_KEY_new_by_curve_name(int);
extern void EC_KEY_free(EC_KEY *);
extern int EC_KEY_generate_key(EC_KEY *);
extern const EC_GROUP *EC_KEY_get0_group(const EC_KEY *);
extern const EC_POINT *EC_KEY_get0_public_key(const EC_KEY *);
extern size_t EC_POINT_point2oct(const EC_GROUP *, const EC_POINT *, int, byte *, size_t, void *);
extern EC_POINT *EC_POINT_new(const EC_GROUP *);
extern void EC_POINT_free(EC_POINT *);
extern int EC_POINT_oct2point(const EC_GROUP *, EC_POINT *, const byte *, size_t, void *);
extern int EC_POINT_is_on_curve(const EC_GROUP *, const EC_POINT *, void *);
extern int ECDH_compute_key(void *, size_t, const EC_POINT *, const EC_KEY *, void *);

static EC_KEY *p256(byte pub[65]) {
    EC_KEY *key = EC_KEY_new_by_curve_name(415); /* NID_X9_62_prime256v1 */
    if (key && EC_KEY_generate_key(key) == 1 &&
        EC_POINT_point2oct(EC_KEY_get0_group(key), EC_KEY_get0_public_key(key),
                           4, pub, 65, NULL) == 65) return key;
    EC_KEY_free(key);
    return NULL;
}

bool token_reboot(Token *t) {
    if (t->secret) EC_KEY_free(t->secret);
    sodium_memzero(t->binding, 32);
    t->bound = false;
    t->secret = p256(t->public_key);
    return t->secret != NULL;
}

void destroy_token(Token *t) {
    if (t->secret) EC_KEY_free(t->secret);
    sodium_memzero(t, sizeof *t);
}

static bool derive(EC_KEY *sk, const byte pk[65], byte keys[64]) {
    const EC_GROUP *group = EC_KEY_get0_group(sk);
    EC_POINT *peer = EC_POINT_new(group);
    byte z[32], prk[32], salt[32] = {0};
    bool ok = peer && pk[0] == 4 && EC_POINT_oct2point(group, peer, pk, 65, NULL) == 1 &&
        EC_POINT_is_on_curve(group, peer, NULL) == 1 &&
        ECDH_compute_key(z, 32, peer, sk, NULL) == 32 &&
        !crypto_kdf_hkdf_sha256_extract(prk, salt, 32, z, 32) &&
        !crypto_kdf_hkdf_sha256_expand(keys, 32, "CTAP2 HMAC key", 14, prk) &&
        !crypto_kdf_hkdf_sha256_expand(keys+32, 32, "CTAP2 AES key", 13, prk);
    sodium_memzero(prk, 32);
    EC_POINT_free(peer);
    sodium_memzero(z, 32);
    return ok;
}

static bool valid_pin(const char *pin) {
    size_t len = strlen(pin);
    if (len < 4 || len > 63) return false;
    CFStringRef s = CFStringCreateWithBytes(NULL, (const byte *)pin, len, kCFStringEncodingUTF8, false);
    if (!s) return false;
    CFRelease(s);
    size_t count = 0;
    for (size_t i = 0; i < len; i++) count += (pin[i] & 0xc0) != 0x80;
    return count >= 4;
}

bool setup_request(const byte pk[65], const char *pin, Setup *m) {
    if (!valid_pin(pin)) return false;
    EC_KEY *sk = p256(m->public_key);
    if (!sk) return false;
    byte keys[64], plain[64] = {0};
    memcpy(plain, pin, strlen(pin));
    size_t written = 0;
    bool ok = derive(sk, pk, keys) &&
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, keys+32, 32, NULL,
                plain, 64, m->encrypted, 64, &written) == kCCSuccess && written == 64;
    if (ok) crypto_auth_hmacsha256(m->tag, m->encrypted, 64, keys);
    EC_KEY_free(sk);
    sodium_memzero(keys, 64);
    sodium_memzero(plain, 64);
    return ok;
}

bool setup(Token *t, const Setup *m) {
    byte keys[64], plain[64], hash[32];
    size_t written = 0;
    bool ok = t->secret && !t->configured && derive(t->secret, m->public_key, keys) &&
        !crypto_auth_hmacsha256_verify(m->tag, m->encrypted, 64, keys) &&
        CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, keys+32, 32, NULL,
                m->encrypted, 64, plain, 64, &written) == kCCSuccess &&
        written == 64 && !plain[63] && valid_pin((char *)plain);
    if (ok) {
        size_t len = strlen((char *)plain);
        ok = sodium_is_zero(plain+len, 64-len);
        if (ok) {
            crypto_hash_sha256(hash, plain, len);
            memcpy(t->pin_hash, hash, 16);
            t->configured = true;
        }
    }
    sodium_memzero(hash, 32);
    sodium_memzero(keys, 64);
    sodium_memzero(plain, 64);
    return ok;
}

/* draft-irtf-cfrg-cpace-21, sections 6-8. Initiator/responder order. */
typedef crypto_hash_sha512_state Hash;
static const byte dsi[] = "CPaceRistretto255";

static size_t prefix_size(size_t n) {
    size_t size = 1;
    while (n >= 128) {
        n >>= 7;
        size++;
    }
    return size;
}

static void field(Hash *h, const byte *p, size_t len) {
    size_t n = len;
    do {
        byte b = n & 127;
        n >>= 7;
        if (n) b |= 128;
        crypto_hash_sha512_update(h, &b, 1);
    } while (n);
    if (len) crypto_hash_sha512_update(h, p, len);
}

static void generator(byte g[32], const byte *prs, size_t pn,
                      const byte *ci, size_t cn, const byte *sid, size_t sn) {
    Hash h;
    byte seed[64], zeros[128] = {0};
    size_t used = sizeof dsi + pn + prefix_size(pn) + 1;
    crypto_hash_sha512_init(&h);
    field(&h, dsi, sizeof dsi-1);
    field(&h, prs, pn);
    field(&h, zeros, used < 128 ? 128-used : 0);
    field(&h, ci, cn);
    field(&h, sid, sn);
    crypto_hash_sha512_final(&h, seed);
    crypto_core_ristretto255_from_hash(g, seed);
    sodium_memzero(seed, sizeof seed);
}

static void derive_isk(byte isk[64], const byte *sid, size_t sn, const byte k[32],
                       const byte a[32], const byte *ada, size_t an,
                       const byte b[32], const byte *adb, size_t bn) {
    Hash h;
    static const byte label[] = "CPaceRistretto255_ISK";
    crypto_hash_sha512_init(&h);
    field(&h, label, sizeof label-1);
    field(&h, sid, sn);
    field(&h, k, 32);
    field(&h, a, 32);
    field(&h, ada, an);
    field(&h, b, 32);
    field(&h, adb, bn);
    crypto_hash_sha512_final(&h, isk);
}

static bool share(const byte password[16], const byte sid[32], const byte pk[65],
                  byte scalar[32], byte out[32]) {
    byte ci[70] = {1,'C',1,'T',65}, g[32];
    memcpy(ci+5, pk, 65);
    generator(g, password, 16, ci, sizeof ci, sid, 32);
    bool ok = !crypto_scalarmult_ristretto255(out, scalar, g);
    sodium_memzero(g, 32);
    return ok;
}

static bool finish(const Request *r, const byte reply[32], byte scalar[32],
                   const byte peer[32], byte key[32]) {
    byte k[32], isk[64];
    bool ok = sodium_memcmp(r->share, reply, 32) &&
              !crypto_scalarmult_ristretto255(k, scalar, peer);
    sodium_memzero(scalar, 32);
    if (ok) {
        derive_isk(isk, r->sid, 32, k, r->share, NULL, 0, reply, NULL, 0);
        /* Application key separation, outside CPace. */
        static const byte info[] = "CTAP2 binding/v1";
        crypto_auth_hmacsha256_state h;
        crypto_auth_hmacsha256_init(&h, isk, sizeof isk);
        crypto_auth_hmacsha256_update(&h, info, sizeof info-1);
        crypto_auth_hmacsha256_final(&h, key);
    }
    sodium_memzero(isk, sizeof isk);
    sodium_memzero(k, sizeof k);
    return ok;
}

bool bind_start(Client *c, const char *pin, const byte pk[65]) {
    sodium_memzero(c, sizeof *c);
    if (!valid_pin(pin)) return false;
    byte hash[32];
    crypto_hash_sha256(hash, (const byte *)pin, strlen(pin));
    randombytes_buf(c->request.sid, 32);
    crypto_core_ristretto255_scalar_random(c->scalar);
    c->pending = share(hash, c->request.sid, pk, c->scalar, c->request.share);
    sodium_memzero(hash, 32);
    return c->pending;
}

bool bind_token(Token *t, const Request *r, byte reply[32]) {
    byte scalar[32];
    sodium_memzero(t->binding, 32);
    crypto_core_ristretto255_scalar_random(scalar);
    t->bound = t->configured && t->secret &&
        share(t->pin_hash, r->sid, t->public_key, scalar, reply) &&
        finish(r, reply, scalar, r->share, t->binding);
    sodium_memzero(scalar, 32);
    return t->bound;
}

bool bind_finish(Client *c, const byte reply[32]) {
    if (!c->pending) return false;
    c->pending = false;
    c->bound = finish(&c->request, reply, c->scalar, reply, c->binding);
    return c->bound;
}

bool auth(Client *c, const byte *msg, size_t len, byte tag[32]) {
    if (!c->bound) return false;
    crypto_auth_hmacsha256(tag, msg, len, c->binding);
    sodium_memzero(c->binding, 32);
    c->bound = false;
    return true;
}

bool validate(Token *t, const byte *msg, size_t len, const byte tag[32]) {
    bool ok = t->bound && !crypto_auth_hmacsha256_verify(tag, msg, len, t->binding);
    sodium_memzero(t->binding, 32);
    t->bound = false;
    return ok;
}

