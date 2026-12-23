#include "ctap.h"
#include <sodium.h>
#include <string.h>
/* Count Unicode scalar values in canonical UTF-8. */
bool pin_value(byte out[32],const char *pin) {
    if(!pin) return false;
    size_t n=strlen(pin),count=0;
    if(n<4 || n>63) return false;
    const byte *s=(const byte *)pin;
    for(size_t i=0;i<n;count++) {
        unsigned x=s[i++];
        if(x<128) continue;
        if(x<194 || x>244) return false;
        unsigned more=x<224?1:x<240?2:3;
        if(i+more>n || (x==224 && s[i]<160) || (x==237 && s[i]>=160) ||
           (x==240 && s[i]<144) || (x==244 && s[i]>=144)) return false;
        while(more--) if((s[i++]&192)!=128) return false;
    }
    return count>=4 && !crypto_hash_sha256(out,s,n);
}
void destroy_token(Token *t) { sodium_memzero(t,sizeof *t); }
bool bind_start(Client *c,const char *pin,const byte *id) {
    byte pw[32];
    sodium_memzero(c,sizeof *c);
    c->pending=pin_value(pw,pin) && pake_start(&c->state,pw,id);
    sodium_memzero(pw,32);
    return c->pending;
}
bool bind_token(Token *t,const Request *r,Reply *b) {
    sodium_memzero(t->binding,32);
    t->bound=false;
    if(!t->configured || t->failures>=PIN_LIMIT) return false;
    t->failures++;
    t->bound=pake_reply(r,t->pw,t->id,b,t->binding);
    return t->bound;
}
bool bind_finish(Client *c,const Reply *b) {
    if(!c->pending) return false;
    c->pending=false;
    c->bound=pake_finish(&c->state,b,c->binding);
    return c->bound;
}
static bool command_tag(byte tag[32],const byte *msg,size_t n,byte key[32]) {
    byte sub[32];
    static const byte label[]="CTAP/TEMPO/command/v1";
    crypto_auth_hmacsha256(sub,label,sizeof label-1,key);
    sodium_memzero(key,32);
    int rc=crypto_auth_hmacsha256(tag,msg,n,sub);
    sodium_memzero(sub,32);
    return !rc;
}
bool auth(Client *c,const byte *m,size_t n,byte *tag) {
    if(!c->bound) return false;
    c->bound=false;
    return command_tag(tag,m,n,c->binding);
}
bool validate(Token *t,const byte *m,size_t n,const byte *tag) {
    if(!t->bound) return false;
    byte local[32];
    t->bound=false;
    bool ok=command_tag(local,m,n,t->binding) && !sodium_memcmp(local,tag,32);
    sodium_memzero(local,32);
    if(ok) t->failures=0;
    return ok;
}
