/* Device credential registration and verification with optional biometric matching. */
#pragma once
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
typedef uint8_t byte;
#ifndef FIDO_MLKEM
#define FIDO_MLKEM 1024
#endif
#if FIDO_MLKEM == 512
enum { PK = 800, SK = 1632, CT = 768 };
#elif FIDO_MLKEM == 768
enum { PK = 1184, SK = 2400, CT = 1088 };
#elif FIDO_MLKEM == 1024
enum { PK = 1568, SK = 3168, CT = 1568 };
#else
#error Unsupported ML-KEM parameter set
#endif
enum { BIO = 64, BOX = CT+24+96+16 };
typedef struct {
    byte rp[32], uid[32], ch[32], phi[CT], nonce[32];
    bool dual, enroll;
} Challenge;
typedef struct {
    byte cid[32], uid[32], ad[42], data[64], proof[PK], box[BOX];
    bool dual;
} Response;
typedef struct {
    byte rp[32], uid[32], cid[32], sk[SK], mask[BIO];
    uint64_t count;
    bool dual, registered;
} Authenticator;
typedef struct FidoSite {
    byte rp[32], pk[PK], sk[SK];
    size_t refs;
    unsigned threshold;
    bool dual;
} FidoSite;
typedef struct Server {
    FidoSite *site;
    byte uid[32], cid[32], device_pk[PK], reference[BOX];
    uint64_t count;
    bool shared, registered, busy;
} Server;
typedef struct {
    Challenge challenge;
    byte tb[32], key[32];
    bool pending;
    Server *owner;
} Session;

/* One server record per account. Zero-initialize authenticator and session. */
void clear_server(Server *);
bool init_server(Server *, const char *rp, bool dual, unsigned threshold);
bool begin(Server *, Session *, const byte tb[32], bool enroll);
bool respond(Authenticator *, const char *rp, const byte server_pk[PK], const Challenge *,
             const byte tb[32], bool present, const byte *feature, Response *);
bool verify(Server *, Session *, const Response *);

bool respond_measured(Authenticator *, const char *, const byte *, const Challenge *,
                        const byte *, bool, const byte *, Response *, uint64_t *);

typedef struct { byte phi[CT], blind[BIO]; } Delivery;
typedef bool (*RemoteReply)(void *,const byte *,size_t,Response *,Delivery *);
bool token_reply(Authenticator *,const Challenge *,const byte [PK],Response *,Delivery *);
bool prepare_response(const char *,const Challenge *,const byte [32],bool,const byte *,Response *);
bool build_response(Authenticator *,const char *,const byte [PK],const Challenge *,const byte [32],bool,
                    const byte *,Response *,void *,uint64_t *,RemoteReply);
