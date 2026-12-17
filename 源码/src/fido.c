/* Client, token and server registration and authentication. */
#include "fido.h"
#include <sodium.h>
#include <time.h>

static uint64_t now(void);
typedef struct { Client client; Token *token; uint64_t token_ns; } Link;

static bool authorize(void *opaque, const byte *command, size_t len) {
    Link *link = opaque;
    byte tag[32];
    if (!auth(&link->client, command, len, tag)) return false;
    uint64_t start = now();
    bool valid = validate(link->token, command, len, tag);
    link->token_ns += now() - start;
    return valid;
}

bool provision(Device *d, const char *pin) {
    Setup request;
    return !d->authorization.configured && token_reboot(&d->authorization) &&
           setup_request(d->authorization.public_key, pin, &request) && setup(&d->authorization, &request);
}

static uint64_t now(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
}

bool transact(Server *s, Device *d, const char *rp, const char *pin,
              const byte tb[32], bool enroll, const byte *feature, Timings *times) {
    uint64_t start = now();
    Session session = {0};
    Link link = {.token = &d->authorization};
    Response response;
    byte reply[32];
    if (!begin(s, &session, tb, enroll)) return false;
    uint64_t challenged = now();
    bool ok = bind_start(&link.client, pin, d->authorization.public_key);
    uint64_t token_start = now();
    ok = ok && bind_token(&d->authorization, &link.client.request, reply);
    link.token_ns = now() - token_start;
    ok = ok && bind_finish(&link.client, reply);
    uint64_t bound = now();
    Authenticator staged = d->device;
    Challenge delivered = session.challenge;
    ok = ok && respond_authorized(&staged, rp, s->pk, &delivered, tb, true,
                                  feature, &response, authorize, &link, &link.token_ns);
    uint64_t responded = now();
    ok = ok && verify(s, &session, &response);
    uint64_t verified = now();
    uint64_t token_ns = link.token_ns;
    if (ok) d->device = staged;
    sodium_memzero(&staged, sizeof staged);
    sodium_memzero(&session, sizeof session);
    sodium_memzero(&link, sizeof link);
    sodium_memzero(d->authorization.binding, 32);
    d->authorization.bound = false;
    if (times) *times = (Timings){challenged-start, bound-challenged,
                                 responded-bound, now()-responded, token_ns,
                                 challenged-start + (verified-responded)};
    return ok;
}
