#include "ctap.h"
#include <sodium.h>
#include <oqs/sha3.h>
#include <string.h>
/* Count Unicode scalar values in canonical UTF-8. */
bool valid_pin(const char *pin) {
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
    return count>=4;
}

bool pin_value(byte out[32],const char *pin) {
    return valid_pin(pin) && !crypto_hash_sha256(out,(const byte *)pin,strlen(pin));
}

bool bind_start(Pending *state, const char *pin) {
    if(!pin_value(state->pw,pin)) return false;
    randombytes_buf(state->request.sid,sizeof state->request.sid);
    pake_start(state);
    return true;
}

bool bind_device(const Device *d, const Request *req, Reply *reply, byte k[32]) {
    return pake_reply(req,d->pin_hash,reply,k);
}

/* 双方按线上字节顺序拼接 transcript = C || T || Request || Reply。
 * sid 已在 Request 中。字符串不含结尾的 NUL，交换记录不含 PIN 哈希值。 */
static void confirmation(const byte k[32],const Request *a,const Reply *b,byte out[32]) {
    OQS_SHA3_shake256_inc_ctx h;
    OQS_SHA3_shake256_inc_init(&h);
    OQS_SHA3_shake256_inc_absorb(&h,(const byte *)"auth",4);
    OQS_SHA3_shake256_inc_absorb(&h,k,32);
    OQS_SHA3_shake256_inc_absorb(&h,(const byte *)"CT",2);
    OQS_SHA3_shake256_inc_absorb(&h,(const byte *)a,sizeof *a);
    OQS_SHA3_shake256_inc_absorb(&h,(const byte *)b,sizeof *b);
    OQS_SHA3_shake256_inc_finalize(&h);
    OQS_SHA3_shake256_inc_squeeze(out,32,&h);
    OQS_SHA3_shake256_inc_ctx_release(&h);
}

static void binding_key(const byte k[32],byte bs[32]) {
    byte input[3+32]="key";
    memcpy(input+3,k,32);
    OQS_SHA3_shake256(bs,32,input,sizeof input);
    sodium_memzero(input,sizeof input);
}

/* 第三条消息是 CTAP Bind 的扩展，原始 TEMPO 密钥不交给 Auth。 */
void bind_finish(Pending *p,const Reply *b,byte confirm[32],byte bs[32]) {
    byte k[32];
    pake_finish(p,b,k);
    confirmation(k,&p->request,b,confirm);
    binding_key(k,bs);
    sodium_memzero(k,sizeof k);
    sodium_memzero(p,sizeof *p);
}

bool bind_confirm(byte k[32],const Request *a,const Reply *b,const byte confirm[32],byte bs[32]) {
    byte expected[32];
    confirmation(k,a,b,expected);
    bool ok=!sodium_memcmp(expected,confirm,sizeof expected);
    if(ok) binding_key(k,bs);
    else sodium_memzero(bs,32);
    sodium_memzero(k,32);
    sodium_memzero(expected,sizeof expected);
    return ok;
}

/* 一次绑定只认证一条命令，随后清除绑定密钥。 */
void auth(byte bs[32], const Frame *command, byte tag[32]) {
    crypto_auth_hmacsha256(tag,command->data,command->len,bs);
    sodium_memzero(bs,32);
}

bool validate(byte bs[32], const Frame *command, const byte tag[32], bool (*touch)(void)) {
    byte expected[32];
    auth(bs,command,expected);
    return !sodium_memcmp(expected,tag,32) && touch();
}
