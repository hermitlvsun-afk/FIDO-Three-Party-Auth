#pragma once
#include "fido.h"
#include "ctap.h"
#include "webauthn.h"
#include <time.h>
struct Device {
    Token authorization;
    Authenticator device;
    Authenticator *extra;
    size_t selected, extra_count, extra_capacity;
    Presence check;
    Transport transfer;
    void *transport_context;
    void *context;
    byte setup_pk[1184],setup_sk[2400];
    bool busy,issued;
};
static inline Authenticator *selected_record(Device *d) {
    return d->selected ? &d->extra[d->selected-1] : &d->device;
}
#if defined(FIDO_BENCH_RAW) && (defined(__APPLE__) || defined(CLOCK_MONOTONIC_RAW))
#define FIDO_CLOCK CLOCK_MONOTONIC_RAW
#define FIDO_CLOCK_LABEL "CLOCK_MONOTONIC_RAW"
#else
#define FIDO_CLOCK CLOCK_MONOTONIC
#define FIDO_CLOCK_LABEL "CLOCK_MONOTONIC"
#endif
static inline uint64_t now(void) {
    struct timespec ts;
    if(clock_gettime(FIDO_CLOCK,&ts)) return 0;
    return (uint64_t)ts.tv_sec*1000000000u+(uint64_t)ts.tv_nsec;
}
