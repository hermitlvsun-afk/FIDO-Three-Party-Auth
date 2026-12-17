/* Client-token PIN setup, CPace binding and command authorization. */
#pragma once
#include <stddef.h>
typedef struct ec_key_st EC_KEY;
#include <stdbool.h>
#include <stdint.h>

typedef uint8_t byte;
typedef struct {
    EC_KEY *secret;
    byte public_key[65], pin_hash[16], binding[32];
    bool configured, bound;
} Token;
typedef struct { byte public_key[65], encrypted[64], tag[32]; } Setup;
typedef struct { byte sid[32], share[32]; } Request;
typedef struct { Request request; byte scalar[32], binding[32]; bool pending, bound; } Client;

/* Initialize Token and Client to zero. One outstanding binding per token. */
bool token_reboot(Token *token);
void destroy_token(Token *token);
bool setup_request(const byte server[65], const char *pin, Setup *msg);
bool setup(Token *token, const Setup *msg);
bool bind_start(Client *client, const char *pin, const byte server[65]);
bool bind_token(Token *token, const Request *request, byte reply[32]);
bool bind_finish(Client *client, const byte reply[32]);
bool auth(Client *client, const byte *message, size_t len, byte tag[32]);
bool validate(Token *token, const byte *message, size_t len, const byte tag[32]);
