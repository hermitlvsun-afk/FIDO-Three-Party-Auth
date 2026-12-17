/* Client, token and server registration and authentication. */
#pragma once
#include "ctap.h"
#include "webauthn.h"

typedef struct {
    Token authorization;
    Authenticator device;
} Device;

typedef struct {
    uint64_t challenge, bind, response, verify, token, server;
} Timings;

bool provision(Device *device, const char *pin);
bool transact(Server *server, Device *device, const char *rp, const char *pin,
              const byte tb[32], bool enroll, const byte *feature, Timings *times);
