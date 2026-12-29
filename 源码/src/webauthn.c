/* 图 31、34、35。协议消息按字段拼接，密钥和本地状态不随结构体发送。 */
#include "fido.h"
#include "biometric.h"
#include <sodium.h>
#include <string.h>

static const char site[]="example.org";
/* 图 31 的 id_U 是用户名。单账户示例固定为 alice，uid 由服务器另行生成。 */
static const char username[]="alice";
enum { SITE_LEN=sizeof site-1, USER_LEN=sizeof username-1, THRESHOLD=150 };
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

/* 注册挑战不带 n，登录挑战不重发 uid 和算法列表。 */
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
    byte name[SITE_LEN];
    return take(r,name,sizeof name) && !memcmp(name,site,sizeof name);
}

typedef struct { byte up, uv; } Flags;
typedef struct { byte rp[32], count[8]; Flags flags; } AuthData;
/* 图 31、34。注册头之后依次是变长公钥、算法对、UP 和 UV。 */
typedef struct { byte rp[32], user[USER_LEN], count[8], cid[32]; } RegHead;
typedef struct { byte cid[32]; AuthData ad; byte tag[32], uid[32]; } Assertion;
typedef struct { byte phi[MAX_CT], blind[BIO_BYTES]; } Delivery;
_Static_assert(sizeof(AuthData)==42 && sizeof(Algorithm)==2 &&
               sizeof(RegHead)==72+USER_LEN && sizeof(Assertion)==138,"byte encoding");

uint64_t counter(const byte count[8]) {
    uint64_t n=0;
    for (int i=0;i<8;i++) n=(n<<8)|count[i];
    return n;
}

static void site_hash(byte out[32]) {
    crypto_generichash(out,32,(const byte *)site,SITE_LEN,NULL,0);
}

/* 客户端计算 h，服务器独立复算。认证器只用命令里的 h。 */
static void digest(byte h[32], const byte data[64], const byte *phi, size_t n) {
    crypto_generichash_state hash;
    crypto_generichash_init(&hash,NULL,0,32);
    crypto_generichash_update(&hash,data,64);
    if (n) crypto_generichash_update(&hash,phi,n);
    crypto_generichash_final(&hash,h,32);
}
static void proof(byte out[32], const byte key[32], const AuthData *ad, const byte h[32]) {
    byte msg[sizeof *ad+32];
    memcpy(msg,ad,sizeof *ad);
    memcpy(msg+sizeof *ad,h,32);
    crypto_auth_hmacsha512256(out,msg,sizeof msg,key);
}

/* rChall / aChall。站点密钥通过示例的可信目录预置给客户端。 */
bool server_challenge(Account *s, bool reg, bool uv, const byte tb[32], Session *x, Frame *out) {
    *x=(Session){.uv=uv};
    memcpy(x->tb,tb,32);
    randombytes_buf(x->ch,32);
    out->len=0;
    put(out,site,SITE_LEN);
    put(out,x->ch,32);
    if (reg) {
        randombytes_buf(s->uid,32);
        put(out,s->uid,32);
        x->offers=s->policy;
        put(out,&x->offers,sizeof x->offers);
        put(out,&x->uv,1);
    } else {
        const Kem *k=find_alg(s->alg);
        if (!k || k->enc(x->phi,x->key,s->pk)) return false;
        put(out,x->phi,k->ct);
        Flags flags={1,uv};
        put(out,&flags,sizeof flags);
        if (s->dual) {
            randombytes_buf(x->nonce,32);
            put(out,x->nonce,32);
        }
    }
    return true;
}

/* rCom / aCom。挑战 ch、令牌绑定状态 tb 和特征验证用的随机数 n 只在客户端与服务器之间传递。 */
bool client_command(Client *c, bool reg, bool dual, const byte tb[32],
                    const Frame *challenge, Frame *cmd) {
    Reader r={challenge->data,challenge->len};
    byte h[32], phi[MAX_CT], ot_pk[MAX_PK];
    Offers offers;
    Flags flags={1,0};
    size_t ct=0;
    if (!read_site(&r) || !take(&r,c->data,32)) return false;
    memcpy(c->data+32,tb,32);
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
    digest(h,c->data,phi,ct);
    cmd->len=0;
    put(cmd,site,SITE_LEN);
    if (reg) {
        put(cmd,username,USER_LEN);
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
bool device_reply(Device *d, bool reg, const Frame *cmd, bool (*verify_user)(void), Frame *out) {
    Reader r={cmd->data,cmd->len};
    Flags flags;
    Offers offers;
    byte h[32], user[USER_LEN], uid[32], ot_pk[MAX_PK], phi[MAX_CT], pk[MAX_PK], key[32];
    if (!read_site(&r) ||
        (reg && (!take(&r,user,USER_LEN) || memcmp(user,username,USER_LEN) || !take(&r,uid,32))) ||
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

    out->len=0;
    if (reg) {
        RegHead head={0};
        if (k->keygen(pk,d->sk)) return false;
        d->alg=alg;
        memset(d->count,0,sizeof d->count);
        memcpy(d->uid,uid,32);
        site_hash(d->rp);
        randombytes_buf(d->cid,32);
        if (d->dual) randombytes_buf(d->mask,BIO_BYTES);
        memcpy(head.rp,d->rp,32);
        memcpy(head.user,user,USER_LEN);
        memcpy(head.cid,d->cid,32);
        put(out,&head,sizeof head);
        put(out,pk,k->pk);
        put(out,&alg,sizeof alg);
        put(out,&flags,sizeof flags);
    } else {
        Assertion a={.ad.flags=flags};
        site_hash(a.ad.rp);
        if (sodium_memcmp(d->rp,a.ad.rp,32) || counter(d->count)==UINT64_MAX) return false;
        for (int i=7;i>=0;i--) if (++d->count[i]) break;
        memcpy(a.ad.count,d->count,8);
        memcpy(a.cid,d->cid,32);
        memcpy(a.uid,d->uid,32);
        if (k->dec(key,phi,d->sk)) return false;
        proof(a.tag,key,&a.ad,h);
        sodium_memzero(key,sizeof key);
        put(out,&a,sizeof a);
    }
    if (d->dual) {
        Delivery delivery;
        if (project_mlkem_1024_enc(delivery.phi,key,ot_pk)) return false;
        randombytes_buf_deterministic(delivery.blind,BIO_BYTES,key);
        for (size_t i=0;i<BIO_BYTES;i++) delivery.blind[i]^=d->mask[i];
        sodium_memzero(key,sizeof key);
        put(out,&delivery,sizeof delivery);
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

bool client_response(Client *c, bool reg, const Frame *reply, const byte *pk,
                     const byte *feature, Frame *out) {
    size_t extra=feature?sizeof(Delivery):0;
    if (reply->len<extra) return false;
    size_t len=reply->len-extra;
    size_t fixed=sizeof(RegHead)+sizeof(Algorithm)+sizeof(Flags);
    if (reg ? (len<=fixed || len>fixed+MAX_PK) : len!=sizeof(Assertion)) return false;
    out->len=0;
    put(out,c->data,64);
    put(out,reply->data,len);
    if (!feature) return true;

    Delivery delivery;
    memcpy(&delivery,reply->data+len,extra);
    byte key[32], plain[32+BIO_BYTES];
    size_t prefix=reg?0:32;
    if (!pk || project_mlkem_1024_dec(key,delivery.phi,c->ot_sk)) return false;
    if (!reg) memcpy(plain,c->nonce,32);
    randombytes_buf_deterministic(plain+prefix,BIO_BYTES,key);
    for (size_t i=0;i<BIO_BYTES;i++) plain[prefix+i]^=delivery.blind[i]^feature[i];
    byte aad[AAD_LEN];
    if (reg) feature_aad(aad,c->uid,reply->data+offsetof(RegHead,cid));
    else feature_aad(aad,reply->data+offsetof(Assertion,uid),reply->data+offsetof(Assertion,cid));
    bool ok=encrypt_feature(out,pk,plain,prefix+BIO_BYTES,aad);
    sodium_memzero(plain,sizeof plain);
    sodium_memzero(key,sizeof key);
    return ok;
}

/* 第一因子成功时立即更新其记录。第二因子拒绝不回滚第一因子的计数。 */
static bool first_factor(Account *s, bool reg, const Session *x, Reader *r) {
    byte data[64], rp[32];
    site_hash(rp);
    if (!take(r,data,64) || sodium_memcmp(data,x->ch,32) ||
        sodium_memcmp(data+32,x->tb,32)) return false;
    if (reg) {
        RegHead head;
        Algorithm alg;
        Flags flags;
        size_t tail=sizeof alg+sizeof flags;
        if (!take(r,&head,sizeof head) || r->left<=tail ||
            sodium_memcmp(head.rp,rp,32) || memcmp(head.user,username,USER_LEN) ||
            counter(head.count)!=0) return false;
        size_t pk_len=r->left-tail;
        if (pk_len>MAX_PK || !take(r,s->pk,pk_len) || !take(r,&alg,sizeof alg) ||
            !take(r,&flags,sizeof flags) || flags.up!=1 || flags.uv!=x->uv ||
            !offered(&x->offers,alg)) return false;
        const Kem *k=find_alg(alg);
        if (!k || k->pk!=pk_len || !valid_pk(k,s->pk)) return false;
        s->alg=alg;
        memcpy(s->cid,head.cid,32);
        memcpy(s->count,head.count,8);
    } else {
        Assertion a;
        byte h[32], expected[32];
        const Kem *k=find_alg(s->alg);
        if (!k || !take(r,&a,sizeof a) || r->left || sodium_memcmp(a.cid,s->cid,32) ||
            sodium_memcmp(a.ad.rp,rp,32) || sodium_memcmp(a.uid,s->uid,32) ||
            a.ad.flags.up!=1 || a.ad.flags.uv!=x->uv ||
            counter(a.ad.count)<=counter(s->count)) return false;
        digest(h,data,x->phi,k->ct);
        proof(expected,x->key,&a.ad,h);
        if (sodium_memcmp(a.tag,expected,32)) return false;
        memcpy(s->count,a.ad.count,8);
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

bool server_verify(Account *s, bool reg, const Session *x, const Frame *response, bool *first_ok) {
    size_t box=s->dual ? REF_SIZE+(reg?0:32) : 0;
    *first_ok=false;
    if (response->len<box) return false;
    Reader r={response->data,response->len-box};
    bool b1=first_factor(s,reg,x,&r);
    bool b2=!s->dual || second_factor(s,reg,x,response->data+response->len-box);
    *first_ok=b1;
    return b1 && b2;
}
