#pragma once
#include "pake.h"
enum { PIN_LIMIT=8 };
typedef struct {
    byte id[32], pw[32], binding[32];
    unsigned failures;
    bool configured, bound;
} Token;
typedef struct { Pending state; byte binding[32]; bool pending,bound; } Client;
bool pin_value(byte out[32],const char *);
bool bind_start(Client *,const char *,const byte *);
bool bind_token(Token *,const Request *,Reply *);
bool bind_finish(Client *,const Reply *);
bool auth(Client *,const byte *,size_t,byte *);
bool validate(Token *,const byte *,size_t,const byte *);
void destroy_token(Token *);
