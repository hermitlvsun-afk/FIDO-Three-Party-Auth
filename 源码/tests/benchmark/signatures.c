/* Standalone single-factor comparison. This benchmark has no production API.
 * A registered credential signs ad || H(client data) instead of using a KEM.
 * Time the same client preparation as the independent single-factor test.
 * Exclude registration, PIN authorization, transport and serialization. */
#include "core.h"
#include <inttypes.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WARMUP = 30, RUNS = 1000 };
static const char rp[] = "example.org";
static const char *const algorithms[] = {
    OQS_SIG_alg_dilithium_2, OQS_SIG_alg_dilithium_3, OQS_SIG_alg_dilithium_5,
    OQS_SIG_alg_falcon_512, OQS_SIG_alg_falcon_1024,
    OQS_SIG_alg_sphincs_shake_128f_simple, OQS_SIG_alg_sphincs_shake_192f_simple,
    OQS_SIG_alg_sphincs_shake_256f_simple
};

typedef struct {
    byte rp[32], uid[32], cid[32];
    uint64_t counter;
} Record;

static void require(bool ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "Signature benchmark failed: %s\n", what);
        exit(EXIT_FAILURE);
    }
}

static void signed_data(byte out[74], const Response *r) {
    memcpy(out, r->ad, sizeof r->ad);
    require(crypto_generichash(out + sizeof r->ad, 32, r->data, sizeof r->data, NULL, 0) == 0,
            "hash");
}

static size_t sign_reply(const OQS_SIG *alg, Record *device, const byte *sk,
                         const Challenge *c, Response *r, byte *signature) {
    require(!sodium_memcmp(c->rp, device->rp, 32) && !sodium_memcmp(c->uid, device->uid, 32),
            "credential selection");
    memcpy(r->cid, device->cid, 32);
    memcpy(r->uid, device->uid, 32);
    memcpy(r->ad, device->rp, 32);
    ++device->counter;
    for (int i = 0; i < 8; ++i) r->ad[39-i] = (byte)(device->counter >> (8*i));
    r->ad[40] = 1;
    r->ad[41] = 0;
    byte message[74];
    signed_data(message, r);
    size_t n = 0;
    require(OQS_SIG_sign(alg, signature, &n, message, sizeof message, sk) == OQS_SUCCESS &&
            n > 0 && n <= alg->length_signature, "sign");
    return n;
}

static void check_reply(const OQS_SIG *alg, Record *server, const byte *pk,
                        const Challenge *c, const byte channel[32], const Response *r,
                        const byte *signature, size_t n) {
    uint64_t counter = 0;
    for (int i = 32; i < 40; ++i) counter = (counter << 8) | r->ad[i];
    require(counter > server->counter && !r->dual && r->ad[40] == 1 && r->ad[41] == 0 &&
            !sodium_memcmp(r->uid, server->uid, 32) && !sodium_memcmp(r->cid, server->cid, 32) &&
            !sodium_memcmp(r->ad, server->rp, 32) && !sodium_memcmp(r->data, c->ch, 32) &&
            !sodium_memcmp(r->data + 32, channel, 32), "response fields");
    byte message[74];
    signed_data(message, r);
    require(OQS_SIG_verify(alg, message, sizeof message, signature, n, pk) == OQS_SUCCESS,
            "verify");
    server->counter = counter;
}

static void benchmark(const char *name) {
    OQS_SIG *alg = OQS_SIG_new(name);
    require(alg != NULL, name);
    byte *pk = malloc(alg->length_public_key), *sk = malloc(alg->length_secret_key);
    byte *signature = malloc(alg->length_signature);
    require(pk && sk && signature, "allocation");
    require(OQS_SIG_keypair(alg, pk, sk) == OQS_SUCCESS, "keypair");
    Record server = {0};
    require(!crypto_generichash(server.rp, 32, (const byte *)rp, strlen(rp), NULL, 0), "site");
    randombytes_buf(server.uid, 32);
    randombytes_buf(server.cid, 32);
    Record device = server;
    for (int trial = -WARMUP; trial < RUNS; ++trial) {
        byte channel[32];
        Challenge c = {0};
        Response r;
        randombytes_buf(channel, sizeof channel);
        uint64_t start = now();
        memcpy(c.rp, server.rp, 32);
        memcpy(c.uid, server.uid, 32);
        randombytes_buf(c.ch, 32);
        uint64_t ready = now();
        require(prepare_response(rp, &c, channel, true, NULL, &r), "prepare response");
        uint64_t command = now();
        size_t n = sign_reply(alg, &device, sk, &c, &r, signature);
        uint64_t reply = now();
        check_reply(alg, &server, pk, &c, channel, &r, signature, n);
        uint64_t end = now();
        require(start && ready > start && command > ready && reply > command && end > reply,
                "timer resolution");
        /* Challenge, command, authenticator reply, submitted response.
         * Both return paths carry the actual (possibly variable) signature. */
        size_t cc = 98 + 132 + (106 + n) + (171 + n);
        if (trial >= 0) {
            printf("%u,%s,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%zu,%zu\n",
                   (unsigned)alg->claimed_nist_level, alg->method_name, trial, reply - command,
                   command - ready, (ready - start) + (end - reply), end - start, n, cc);
        }
    }
    OQS_MEM_secure_free(sk, alg->length_secret_key);
    free(pk);
    free(signature);
    OQS_SIG_free(alg);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--clock")) {
        puts(FIDO_CLOCK_LABEL);
        return EXIT_SUCCESS;
    }
    if (argc != 1) return EXIT_FAILURE;
    require(fido_init() == FIDO_OK, "initialization");
    puts("level,algorithm,trial,token_ns,client_ns,server_ns,total_ns,sig_bytes,cc_bytes");
    for (size_t i = 0; i < sizeof algorithms / sizeof *algorithms; ++i) benchmark(algorithms[i]);
    OQS_destroy();
    return ferror(stdout) || fflush(stdout) != 0;
}
