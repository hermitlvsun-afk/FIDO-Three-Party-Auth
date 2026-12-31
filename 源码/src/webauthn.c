/* WebAuthn 消息按字段拼接。临时状态和私钥留在本地。 */
#include "fido.h"
#include "biometric.h"
#include <sodium.h>
#include <string.h>

/* 示例固定站点和用户名。服务器另行分配账户标识 uid，认证器生成凭据标识 cid。 */
static const char id_s[]="example.org";
static const char id_u[]="alice";
enum { ID_S_LEN=sizeof id_s-1, ID_U_LEN=sizeof id_u-1, THRESHOLD=150 };
typedef struct {
    byte rank;
    size_t pk, ct;
    int (*keygen)(byte *,byte *);
    int (*enc)(byte *,byte *,const byte *);
    int (*dec)(byte *,const byte *,const byte *);
} Kem;

#define KEM(k,n,p,q) {k,p,q,project_mlkem_##n##_keypair,project_mlkem_##n##_enc,project_mlkem_##n##_dec}
static const Kem suites[]={
    KEM(4,1024,1568,1568), KEM(3,768,1184,1088), KEM(2,512,800,768)
};

/* 注册协商凭据算法。站点加密和一次性密钥是独立的第二因子参数。 */
static const Kem *find_alg(Algorithm a) {
    for (size_t i=0;i<3;i++)
        if (a.kem==suites[i].rank && a.mac==HMAC512_256) return &suites[i];
    return NULL;
}

static bool offered(const Offers *list, Algorithm a) {
    for (size_t i=0;i<3;i++)
        if (list->pair[i].kem==a.kem && list->pair[i].mac==a.mac) return true;
    return false;
}

static bool valid_pk(const Kem *k, const byte *pk) {
    return canonical(pk,(k->pk-32)*2/3);
}

typedef struct { const byte *data; size_t left; } Reader;
static void put(Frame *f, const void *p, size_t n) {
    /* 最大消息为双因子注册响应，长度小于 4 KiB。 */
    memcpy(f->data+f->len,p,n);
    f->len+=n;
}
static bool take(Reader *r, void *out, size_t n) {
    if (n>r->left) return false;
    memcpy(out,r->data,n);
    r->data+=n;
    r->left-=n;
    return true;
}
static bool read_site(Reader *r) {
    byte name[ID_S_LEN];
    return take(r,name,sizeof name) && !memcmp(name,id_s,sizeof name);
}

typedef struct { byte up, uv; } Flags;
/* ctr_c 由认证器生成并经客户端转交。服务器用 Account.count 保存已核验的值。 */
typedef struct { byte rp[32], ctr_c[8]; Flags flags; } AuthData;
/* 注册响应在 RegHead 后依次附加凭据公钥、算法对、UP 和 UV。 */
typedef struct { byte rp[32], id_u[ID_U_LEN], ctr_c[8], cid[32]; } RegHead;
typedef struct { byte cid[32]; AuthData ad; byte sigma[32], uid[32]; } Assertion;
typedef struct { byte phi[MAX_CT], blind[BIO_BYTES]; } Delivery;
_Static_assert(sizeof(AuthData)==42 && sizeof(Algorithm)==2 &&
               sizeof(RegHead)==72+ID_U_LEN && sizeof(Assertion)==138,"byte encoding");

uint64_t counter(const byte count[8]) {
    uint64_t n=0;
    for (int i=0;i<8;i++) n=(n<<8)|count[i];
    return n;
}

static void site_hash(byte out[32]) {
    crypto_generichash(out,32,(const byte *)id_s,ID_S_LEN,NULL,0);
}

/* 图 31 的 KEM 分支。注册取 H(tb)，登录取 H(tb ∥ φ)。 */
static void digest(byte h[32], const byte tb[32], const byte *phi, size_t n) {
    crypto_generichash_state hash;
    crypto_generichash_init(&hash,NULL,0,32);
    crypto_generichash_update(&hash,tb,32);
    if (n) crypto_generichash_update(&hash,phi,n);
    crypto_generichash_final(&hash,h,32);
}
static void proof(byte out[32], const byte key[32], const AuthData *ad, const byte h[32]) {
    byte msg[sizeof *ad+32];
    memcpy(msg,ad,sizeof *ad);
    memcpy(msg+sizeof *ad,h,32);
    crypto_auth_hmacsha512256(out,msg,sizeof msg,key);
}

/* 注册时发送站点、uid、候选算法和 UV。登录挑战为密文 φ，双因子另附随机数 n。 */
bool server_challenge(Account *s, bool reg, bool uv, const byte tb[32],
                      Session *session, Frame *challenge) {
    *session=(Session){.uv=uv};
    memcpy(session->tb,tb,32);
    challenge->len=0;
    put(challenge,id_s,ID_S_LEN);
    if (reg) {
        randombytes_buf(s->uid,32);
        put(challenge,s->uid,32);
        session->offers=s->policy;
        put(challenge,&session->offers,sizeof session->offers);
        put(challenge,&session->uv,1);
    } else {
        const Kem *k=find_alg(s->alg);
        if (!k || k->enc(session->phi,session->key,s->pk)) return false;
        put(challenge,session->phi,k->ct);
        Flags flags={1,uv};
        put(challenge,&flags,sizeof flags);
        if (s->dual) {
            randombytes_buf(session->nonce,32);
            put(challenge,session->nonce,32);
        }
    }
    return true;
}

/* rCom / aCom。认证器收到摘要 h，登录时还收到封装密文 φ。 */
bool client_command(Client *c, bool reg, bool dual, const byte tb[32],
                    const Frame *challenge, Frame *cmd) {
    Reader r={challenge->data,challenge->len};
    byte h[32], phi[MAX_CT], ot_pk[MAX_PK];
    Offers offers;
    Flags flags={1,0};
    size_t ct=0;
    if (!read_site(&r)) return false;
    memcpy(c->tb,tb,sizeof c->tb);
    if (reg) {
        if (!take(&r,c->uid,32) || !take(&r,&offers,sizeof offers) || !take(&r,&flags.uv,1))
            return false;
    } else {
        size_t suffix=sizeof flags+(dual?32:0);
        if (r.left<=suffix || r.left-suffix>MAX_CT) return false;
        ct=r.left-suffix;
        if (!take(&r,phi,ct) || !take(&r,&flags,sizeof flags) ||
            (dual && !take(&r,c->nonce,32))) return false;
    }
    if (r.left || flags.up!=1 || flags.uv>1) return false;
    digest(h,c->tb,phi,ct);
    cmd->len=0;
    put(cmd,id_s,ID_S_LEN);
    if (reg) {
        put(cmd,id_u,ID_U_LEN);
        put(cmd,c->uid,32);
    }
    put(cmd,h,32);
    if (reg) put(cmd,&offers,sizeof offers);
    put(cmd,&flags,sizeof flags);
    if (!reg) put(cmd,phi,ct);
    if (dual) {
        /* 图 35 两个分量共用站点与注册用户名，命令只需追加一次性公钥。 */
        if (project_mlkem_1024_keypair(ot_pk,c->ot_sk)) return false;
        put(cmd,ot_pk,MAX_PK);
    }
    return true;
}

/* rRsp / aRsp。调用者已经完成 Validate。UV 是独立的本地验证请求。 */
bool device_reply(Device *d, bool reg, const Frame *cmd,
                  bool (*verify_user)(void), Frame *answer) {
    Reader r={cmd->data,cmd->len};
    Flags flags;
    Offers offers;
    byte h[32], user[ID_U_LEN], uid[32], ot_pk[MAX_PK], phi[MAX_CT], pk[MAX_PK], key[32];
    if (!read_site(&r) ||
        (reg && (!take(&r,user,ID_U_LEN) || memcmp(user,id_u,ID_U_LEN) || !take(&r,uid,32))) ||
        !take(&r,h,32) ||
        (reg && !take(&r,&offers,sizeof offers)) || !take(&r,&flags,sizeof flags) ||
        flags.up!=1 || flags.uv>1) return false;

    Algorithm alg=d->alg;
    if (reg) {
        alg=(Algorithm){0};
        for (size_t i=0;i<3;i++) {
            if (find_alg(offers.pair[i])) { alg=offers.pair[i]; break; }
        }
    }
    const Kem *k=find_alg(alg);
    if (!k || (!reg && !take(&r,phi,k->ct)) ||
        (d->dual && (!take(&r,ot_pk,MAX_PK) || !valid_pk(&suites[0],ot_pk))) || r.left)
        return false;
    if (flags.uv && (!verify_user || !verify_user())) return false;

    answer->len=0;
    if (reg) {
        RegHead head;
        if (k->keygen(pk,d->sk)) return false;
        d->alg=alg;
        memset(d->count,0,sizeof d->count);
        memcpy(d->uid,uid,32);
        site_hash(d->rp);
        randombytes_buf(d->cid,32);
        if (d->dual) randombytes_buf(d->mask,BIO_BYTES);
        memcpy(head.rp,d->rp,32);
        memcpy(head.id_u,user,ID_U_LEN);
        memcpy(head.ctr_c,d->count,sizeof head.ctr_c);
        memcpy(head.cid,d->cid,32);
        put(answer,&head,sizeof head);
        put(answer,pk,k->pk);
        put(answer,&alg,sizeof alg);
        put(answer,&flags,sizeof flags);
    } else {
        Assertion a={.ad.flags=flags};
        site_hash(a.ad.rp);
        if (sodium_memcmp(d->rp,a.ad.rp,32) || counter(d->count)==UINT64_MAX) return false;
        for (int i=7;i>=0;i--) if (++d->count[i]) break;
        memcpy(a.ad.ctr_c,d->count,sizeof a.ad.ctr_c);
        memcpy(a.cid,d->cid,32);
        memcpy(a.uid,d->uid,32);
        if (k->dec(key,phi,d->sk)) return false;
        proof(a.sigma,key,&a.ad,h);
        sodium_memzero(key,sizeof key);
        put(answer,&a,sizeof a);
    }
    if (d->dual) {
        Delivery delivery;
        if (project_mlkem_1024_enc(delivery.phi,key,ot_pk)) return false;
        randombytes_buf_deterministic(delivery.blind,BIO_BYTES,key);
        for (size_t i=0;i<BIO_BYTES;i++) delivery.blind[i]^=d->mask[i];
        sodium_memzero(key,sizeof key);
        put(answer,&delivery,sizeof delivery);
    }
    return true;
}

/* 用站点哈希值、用户标识符和凭据标识符在本地构造关联数据。 */
enum { AAD_LEN=32+32+32 };
static void feature_aad(byte aad[AAD_LEN], const byte uid[32], const byte cid[32]) {
    site_hash(aad);
    memcpy(aad+32,uid,32);
    memcpy(aad+64,cid,32);
}

/* 图 35 的 PKE 用 KEM 和认证加密组成。注册加密 w ⊕ s，登录加密 n ∥ (w′ ⊕ s)。 */
static bool encrypt_feature(Frame *out, const byte *pk, const byte *plain,
                            size_t len, const byte aad[AAD_LEN]) {
    byte ct[MAX_CT], iv[24], enc[32+BIO_BYTES+16], key[32];
    if (!valid_pk(&suites[0],pk) || project_mlkem_1024_enc(ct,key,pk)) return false;
    randombytes_buf(iv,sizeof iv);
    int rc=crypto_aead_xchacha20poly1305_ietf_encrypt(enc,NULL,plain,len,aad,AAD_LEN,NULL,iv,key);
    sodium_memzero(key,sizeof key);
    if (rc) return false;
    put(out,ct,MAX_CT);
    put(out,iv,sizeof iv);
    put(out,enc,len+16);
    return true;
}
static bool decrypt_feature(const Account *s, const byte *box, size_t len, byte *plain) {
    byte key[32], aad[AAD_LEN];
    feature_aad(aad,s->uid,s->cid);
    if (project_mlkem_1024_dec(key,box,s->site_sk)) return false;
    const byte *iv=box+MAX_CT;
    int rc=crypto_aead_xchacha20poly1305_ietf_decrypt(plain,NULL,NULL,iv+24,len+16,aad,sizeof aad,iv,key);
    sodium_memzero(key,sizeof key);
    return rc==0;
}

bool client_response(Client *c, bool reg, const Frame *answer, const byte *site_pk,
                     const byte *feature, Frame *response) {
    if ((site_pk == NULL) != (feature == NULL)) return false;
    size_t extra=feature?sizeof(Delivery):0;
    if (answer->len<extra) return false;
    size_t len=answer->len-extra;
    size_t fixed=sizeof(RegHead)+sizeof(Algorithm)+sizeof(Flags);
    if (reg ? (len<=fixed || len>fixed+MAX_PK) : len!=sizeof(Assertion)) return false;
    response->len=0;
    put(response,c->tb,sizeof c->tb);
    put(response,answer->data,len);
    if (!feature) return true;

    Delivery delivery;
    memcpy(&delivery,answer->data+len,extra);
    byte key[32], plain[32+BIO_BYTES];
    size_t prefix=reg?0:32;
    if (project_mlkem_1024_dec(key,delivery.phi,c->ot_sk)) return false;
    if (!reg) memcpy(plain,c->nonce,32);
    randombytes_buf_deterministic(plain+prefix,BIO_BYTES,key);
    for (size_t i=0;i<BIO_BYTES;i++) plain[prefix+i]^=delivery.blind[i]^feature[i];
    byte aad[AAD_LEN];
    if (reg) feature_aad(aad,c->uid,answer->data+offsetof(RegHead,cid));
    else feature_aad(aad,answer->data+offsetof(Assertion,uid),answer->data+offsetof(Assertion,cid));
    bool ok=encrypt_feature(response,site_pk,plain,prefix+BIO_BYTES,aad);
    sodium_memzero(plain,sizeof plain);
    sodium_memzero(key,sizeof key);
    return ok;
}

/* 登录时，凭据核验通过就更新计数值。后续特征验证失败也保留新值。 */
static bool first_factor(Account *s, bool reg, const Session *x, Reader *r) {
    byte tb[32], rp[32];
    site_hash(rp);
    if (!take(r,tb,sizeof tb) || sodium_memcmp(tb,x->tb,sizeof tb)) return false;
    if (reg) {
        RegHead head;
        Algorithm alg;
        Flags flags;
        size_t tail=sizeof alg+sizeof flags;
        if (!take(r,&head,sizeof head) || r->left<=tail ||
            sodium_memcmp(head.rp,rp,32) || memcmp(head.id_u,id_u,ID_U_LEN) ||
            counter(head.ctr_c)!=0) return false;
        size_t pk_len=r->left-tail;
        if (pk_len>MAX_PK || !take(r,s->pk,pk_len) || !take(r,&alg,sizeof alg) ||
            !take(r,&flags,sizeof flags) || flags.up!=1 || flags.uv!=x->uv ||
            !offered(&x->offers,alg)) return false;
        const Kem *k=find_alg(alg);
        if (!k || k->pk!=pk_len || !valid_pk(k,s->pk)) return false;
        s->alg=alg;
        memcpy(s->cid,head.cid,32);
        memcpy(s->count,head.ctr_c,sizeof s->count);
    } else {
        Assertion a;
        byte h[32], expected[32];
        const Kem *k=find_alg(s->alg);
        if (!k || !take(r,&a,sizeof a) || r->left || sodium_memcmp(a.cid,s->cid,32) ||
            sodium_memcmp(a.ad.rp,rp,32) || sodium_memcmp(a.uid,s->uid,32) ||
            a.ad.flags.up!=1 || a.ad.flags.uv!=x->uv ||
            counter(a.ad.ctr_c)<=counter(s->count)) return false;
        digest(h,tb,x->phi,k->ct);
        proof(expected,x->key,&a.ad,h);
        if (sodium_memcmp(a.sigma,expected,32)) return false;
        memcpy(s->count,a.ad.ctr_c,sizeof s->count);
    }
    return true;
}

static bool second_factor(Account *s, bool reg, const Session *x, const byte *box) {
    if (reg) {
        memcpy(s->reference,box,REF_SIZE);
        return true;
    }
    byte sample[32+BIO_BYTES], reference[BIO_BYTES];
    bool ok=decrypt_feature(s,box,sizeof sample,sample) &&
            !sodium_memcmp(sample,x->nonce,32) &&
            decrypt_feature(s,s->reference,sizeof reference,reference) &&
            bio_distance(sample+32,reference)<=THRESHOLD;
    sodium_memzero(sample,sizeof sample);
    sodium_memzero(reference,sizeof reference);
    return ok;
}

bool server_verify(Account *s, bool reg, const Session *session,
                   const Frame *response, bool *first_ok) {
    size_t box=s->dual ? REF_SIZE+(reg?0:32) : 0;
    *first_ok=false;
    if (response->len<box) return false;
    Reader r={response->data,response->len-box};
    bool b1=first_factor(s,reg,session,&r);
    bool b2=!s->dual || second_factor(s,reg,session,response->data+response->len-box);
    *first_ok=b1;
    return b1 && b2;
}
