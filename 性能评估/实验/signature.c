/* 按图 31 的签名分支实现五个对照步骤。只编入测量程序。
 * 报文由连续的字节字段组成，签名字段按 OQS_SIG_sign 实际返回的长度发送。 */
#include "measure.h"

enum { ID=sizeof("example.org")-1 };
static const byte site[ID]="example.org";
typedef struct { byte id[ID],ch[32],up,uv; } Challenge;
typedef struct { byte id[ID],h[32],up,uv; } Command;
typedef struct { byte ch[32],tb[32]; } Data;
typedef struct { byte rp[32],count[8],up,uv; } AuthData;
typedef struct { byte cid[32]; AuthData ad; } Head;
typedef struct { AuthData ad; byte h[32]; } Signed;
struct SignatureRecord {
    byte rp[32],cid[32],uid[32],ctr[8],last[8];
    byte *pk,*sk;
    OQS_SIG *alg;
    const char *name;
    byte *answer, *response;
};
_Static_assert(sizeof(Challenge)==45 && sizeof(Command)==45 &&
               sizeof(Head)==74 && sizeof(Signed)==74 && sizeof(Data)==64,"byte encoding");

static void hash(byte out[32], const void *p, size_t n) {
    CHECK(crypto_generichash(out,32,p,n,NULL,0)==0);
}

static void challenge(Challenge *msg, Data *session, const byte tb[32]) {
    memcpy(session->tb,tb,32);
    randombytes_buf(session->ch,32);
    memcpy(msg->id,site,ID);
    memcpy(msg->ch,session->ch,32);
    msg->up=1;
    msg->uv=0;
}

static bool command(const Challenge *msg, const byte tb[32], Data *data, Command *cmd) {
    if (memcmp(msg->id,site,ID) || msg->up!=1 || msg->uv!=0) return false;
    memcpy(data->ch,msg->ch,32);
    memcpy(data->tb,tb,32);
    memcpy(cmd->id,site,ID);
    hash(cmd->h,data,sizeof *data);
    cmd->up=msg->up;
    cmd->uv=msg->uv;
    return true;
}

static bool reply(SignatureRecord *r, const Command *cmd, byte *answer, size_t *n) {
    Head head;
    if (memcmp(site,cmd->id,ID) || cmd->up!=1 || cmd->uv!=0) return false;
    hash(head.ad.rp,cmd->id,ID);
    if (sodium_memcmp(r->rp,head.ad.rp,32) || counter(r->ctr)==UINT64_MAX) return false;
    for (int j=7;j>=0;j--) if (++r->ctr[j]) break;
    memcpy(head.cid,r->cid,32);
    memcpy(head.ad.count,r->ctr,8);
    head.ad.up=cmd->up;
    head.ad.uv=cmd->uv;
    Signed input={.ad=head.ad};
    memcpy(input.h,cmd->h,32);
    size_t size=0;
    memcpy(answer,&head,sizeof head);
    if (OQS_SIG_sign(r->alg,answer+sizeof head,&size,(const byte *)&input,sizeof input,r->sk)
            !=OQS_SUCCESS || !size || size>r->alg->length_signature) return false;
    memcpy(answer+sizeof head+size,r->uid,32);
    *n=sizeof head+size+32;
    return true;
}

static void assemble(const Data *data, const byte *answer, size_t n, byte *out, size_t *total) {
    memcpy(out,data,sizeof *data);
    memcpy(out+sizeof *data,answer,n);
    *total=sizeof *data+n;
}

static bool verify(SignatureRecord *r, const Data *session, const byte *response, size_t n) {
    byte rp[32];
    Data data;
    Head head;
    if (n<=sizeof data+sizeof head+32) return false;
    memcpy(&data,response,sizeof data);
    memcpy(&head,response+sizeof data,sizeof head);
    hash(rp,site,ID);
    if (sodium_memcmp(&data,session,sizeof data) || sodium_memcmp(rp,head.ad.rp,32) ||
        sodium_memcmp(r->uid,response+n-32,32) || sodium_memcmp(r->cid,head.cid,32) ||
        head.ad.up!=1 || head.ad.uv!=0 || counter(head.ad.count)<=counter(r->last)) return false;
    Signed input={.ad=head.ad};
    hash(input.h,&data,sizeof data);
    size_t offset=sizeof data+sizeof head;
    if (OQS_SIG_verify(r->alg,(const byte *)&input,sizeof input,response+offset,n-offset-32,
                       r->pk)!=OQS_SUCCESS) return false;
    memcpy(r->last,head.ad.count,8);
    return true;
}

SignatureRecord *enroll_signature(const char *name) {
    SignatureRecord *r=calloc(1,sizeof *r);
    CHECK(r);
    r->name=name;
    r->alg=OQS_SIG_new(name);
    CHECK(r->alg);
    r->pk=malloc(r->alg->length_public_key);
    r->sk=malloc(r->alg->length_secret_key);
    size_t capacity=sizeof(Head)+r->alg->length_signature+32;
    r->answer=malloc(capacity);
    r->response=malloc(sizeof(Data)+capacity);
    CHECK(r->pk && r->sk && r->answer && r->response);
    CHECK(OQS_SIG_keypair(r->alg,r->pk,r->sk)==OQS_SUCCESS);
    hash(r->rp,site,ID);
    randombytes_buf(r->cid,32);
    randombytes_buf(r->uid,32);
    return r;
}

void signature_login(Index i, SignatureRecord *r, unsigned step) {
    Sample m={0};
    byte tb[32];
    randombytes_buf(tb,32);
    Challenge msg;
    Command cmd;
    Data data,session;
    TIME(CLOCK_PAIR,(void)0);
    TIME(CHALLENGE,challenge(&msg,&session,tb));
    TRY(COMMAND,command(&msg,tb,&data,&cmd));
    TRY(DEVICE,reply(r,&cmd,r->answer,&m.answer));
    TIME(RESPONSE,assemble(&data,r->answer,m.answer,r->response,&m.response));
    TRY(VERIFY,verify(r,&session,r->response,m.response));
    m.ctr_t=counter(r->ctr);
    m.ctr_s=counter(r->last);
    CHECK(m.ctr_t==step && m.ctr_s==step);
    m.challenge=sizeof msg;
    m.command=sizeof cmd;
    emit(i,"sig",r->name,"login",&m);
}

void close_signature(SignatureRecord *r) {
    sodium_memzero(r->sk,r->alg->length_secret_key);
    OQS_SIG_free(r->alg);
    free(r->pk);
    free(r->sk);
    free(r->answer);
    free(r->response);
    free(r);
}
