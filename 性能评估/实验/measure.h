#pragma once
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "fido.h"
#include <inttypes.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)

enum Slot { CLOCK_PAIR, REBOOT, OFFER, SETUP_C, SETUP_T, SITE, START, BIND_T,
            FINISH, CONFIRM, AUTH, VALIDATE, CHALLENGE, COMMAND, DEVICE,
            RESPONSE, VERIFY, N_TIMES };
typedef struct {
    uint64_t ns[N_TIMES];
    uint64_t ctr_t, ctr_s;
    size_t setup, bind, tag, challenge, command, answer, response;
} Sample;

static inline uint64_t tick(void) {
    struct timespec t;
#ifdef CLOCK_MONOTONIC_RAW
    CHECK(clock_gettime(CLOCK_MONOTONIC_RAW, &t) == 0);
#else
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
#endif
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}

/* 每次只计一段。结果检查、各行输出和相邻两次读钟的开销测量均独立进行。 */
#define TIME(slot, code) do { uint64_t begin_ = tick(); code; \
    m.ns[slot] = tick() - begin_; } while (0)
#define TRY(slot, expr) do { bool success_; TIME(slot, success_ = (expr)); \
    CHECK(success_); } while (0)

typedef struct { int batch, round, position; bool full; } Index;
void emit(Index i, const char *mode, const char *name, const char *action, const Sample *m);
typedef struct SignatureRecord SignatureRecord;
SignatureRecord *enroll_signature(const char *name);
void signature_login(Index i, SignatureRecord *r, unsigned step);
void close_signature(SignatureRecord *r);
