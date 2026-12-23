/* Sealed records. No native structs, pointers or live session keys are stored. */
#include "core.h"
#include <sodium.h>
#include <string.h>
#include <stdlib.h>
enum { DEV=32*5+SK+BIO+8+3, SRV=32*3+2*PK+SK+BOX+8+4, EXTRA=24+16 };
size_t device_blob_size(void) { return DEV+EXTRA; }
size_t server_blob_size(void) { return SRV+EXTRA; }
static void put64(byte *p,uint64_t n) {
    for(int i=7;i>=0;i--){p[i]=(byte)n; n>>=8;}
}
static uint64_t get64(const byte *p) {
    uint64_t n=0;
    for(int i=0;i<8;i++) n=(n<<8)|p[i];
    return n;
}
static FidoStatus seal(byte role,byte *plain,size_t n,const byte *key,uint64_t gen,byte *out,const byte *in) {
    byte ad[16]={'T','M','P','1',role,FIDO_MLKEM/256,0,0};
    put64(ad+8,gen);
    if(in) {
        int rc=crypto_aead_xchacha20poly1305_ietf_decrypt(plain,NULL,NULL,in+24,n+16,ad,16,in,key);
        if(rc) sodium_memzero(plain,n);
        return rc?FIDO_DENIED:FIDO_OK;
    }
    randombytes_buf(out,24);
    int rc=crypto_aead_xchacha20poly1305_ietf_encrypt(out+24,NULL,plain,n,ad,16,NULL,out,key);
    sodium_memzero(plain,n);
    return rc?FIDO_INTERNAL:FIDO_OK;
}
#define PUT(x) do { memcpy(p,x,sizeof(x)); p+=sizeof(x); } while(0)
#define GET(x) do { memcpy(x,p,sizeof(x)); p+=sizeof(x); } while(0)
enum { RECORD = DEV-65, SITE = 32+PK+SK+3, ACCOUNT = 32+64+PK+BOX+8 };

FidoStatus device_select(Device *d, size_t index) {
    if (!d) return FIDO_ARGUMENT;
    if (d->busy || !d->authorization.configured) return FIDO_STATE;
    if (index > d->extra_count) {
        if (index != d->extra_count+1 || index > (SIZE_MAX-DEV-EXTRA)/RECORD ||
            index > SIZE_MAX/sizeof(Authenticator)) return FIDO_ARGUMENT;
        const Authenticator *last = d->extra_count ? &d->extra[d->extra_count-1] : &d->device;
        if (!last->registered) return FIDO_STATE;
        if (index > d->extra_capacity) {
            size_t cap = d->extra_capacity;
            cap = cap && cap <= SIZE_MAX / sizeof(Authenticator) / 2 ? cap*2 : index;
            Authenticator *next = calloc(cap, sizeof *next);
            if (!next) return FIDO_INTERNAL;
            if (d->extra) {
                size_t bytes = d->extra_count*sizeof *next;
                memcpy(next,d->extra,bytes);
                sodium_memzero(d->extra,d->extra_capacity*sizeof *next);
                free(d->extra);
            }
            d->extra=next;
            d->extra_capacity=cap;
        }
        d->extra_count=index;
    }
    d->selected=index;
    return FIDO_OK;
}

size_t device_records_size(const Device *d) {
    return d ? DEV+EXTRA+d->extra_count*RECORD : 0;
}

size_t device_slot_count(const Device *d) {
    return d && d->authorization.configured ? 1 + d->extra_count : 0;
}

FidoStatus device_record_info(const Device *d,size_t index,FidoRecordInfo *out) {
    if (!d || !out || index > d->extra_count) return FIDO_ARGUMENT;
    if (d->busy || !d->authorization.configured) return FIDO_STATE;
    const Authenticator *a=index ? &d->extra[index-1] : &d->device;
    *out=(FidoRecordInfo){.registered=a->registered,.dual=a->dual,.counter=a->count};
    if (a->registered) memcpy(out->credential_id,a->cid,sizeof a->cid);
    return FIDO_OK;
}

FidoStatus server_record_info(const Server *s,FidoRecordInfo *out) {
    if (!s || !out) return FIDO_ARGUMENT;
    if (s->busy) return FIDO_STATE;
    *out=(FidoRecordInfo){.registered=s->registered,.dual=s->site->dual,.counter=s->count};
    if (s->registered) memcpy(out->credential_id,s->cid,sizeof s->cid);
    return FIDO_OK;
}

FidoStatus device_clear_record(Device *d,size_t index,const byte expected_id[32]) {
    if (!d || !expected_id || index > d->extra_count) return FIDO_ARGUMENT;
    if (d->busy || !d->authorization.configured) return FIDO_STATE;
    Authenticator *a=index ? &d->extra[index-1] : &d->device;
    if (!a->registered) return FIDO_STATE;
    if (sodium_memcmp(a->cid,expected_id,sizeof a->cid)) return FIDO_DENIED;
    sodium_memzero(a,sizeof *a);
    /* Reclaim only a free suffix. Interior slots keep their original indices. */
    if (index == d->extra_count) {
        while (d->extra_count && !d->extra[d->extra_count-1].registered)
            --d->extra_count;
        if (d->selected > d->extra_count) d->selected=0;
    }
    return FIDO_OK;
}

FidoStatus device_save(const Device *d,const byte key[32],uint64_t g,byte *out,size_t n) {
    if(!d || !key || !out || n!=device_records_size(d)) return FIDO_ARGUMENT;
    if(d->busy || !d->authorization.configured) return FIDO_STATE;
    byte *buf=malloc(n-EXTRA),*p=buf;
    if(!buf) return FIDO_INTERNAL;
    PUT(d->authorization.id); PUT(d->authorization.pw);
    for(size_t i=0;i<=d->extra_count;i++) {
        const Authenticator *a=i?&d->extra[i-1]:&d->device;
        PUT(a->rp); PUT(a->uid); PUT(a->cid); PUT(a->sk); PUT(a->mask);
        put64(p,a->count); p+=8;
        *p++=a->dual; *p++=a->registered;
    }
    *p=d->authorization.failures;
    FidoStatus rc=seal(d->extra_count?'M':'D',buf,n-EXTRA,key,g,out,NULL);
    free(buf);
    return rc;
}

FidoStatus device_load(Device *d,const byte key[32],uint64_t g,const byte *in,size_t n) {
    if(!d || !key || !in || n<DEV+EXTRA || (n-DEV-EXTRA)%RECORD) return FIDO_ARGUMENT;
    if(d->busy || d->issued || d->authorization.configured) return FIDO_STATE;
    size_t extra=(n-DEV-EXTRA)/RECORD;
    byte *buf=malloc(n-EXTRA),*p=buf;
    if(!buf) return FIDO_INTERNAL;
    FidoStatus rc=seal(extra?'M':'D',buf,n-EXTRA,key,g,NULL,in);
    if(rc!=FIDO_OK) { free(buf); return rc; }
    if(extra && !(d->extra=calloc(extra,sizeof *d->extra))) {
        sodium_memzero(buf,n-EXTRA); free(buf); return FIDO_INTERNAL;
    }
    d->extra_count=d->extra_capacity=extra;
    d->selected=0;
    GET(d->authorization.id); GET(d->authorization.pw);
    for(size_t i=0;i<=extra;i++) {
        Authenticator *a=i?&d->extra[i-1]:&d->device;
        GET(a->rp); GET(a->uid); GET(a->cid); GET(a->sk); GET(a->mask);
        a->count=get64(p); p+=8;
        a->dual=*p++; a->registered=*p++;
    }
    d->authorization.failures=*p;
    d->authorization.configured=true;
    sodium_memzero(buf,n-EXTRA); free(buf);
    return FIDO_OK;
}
FidoStatus server_save(const Server *s,const byte key[32],uint64_t g,byte *out,size_t n) {
    if(!s || !key || !out || n!=server_blob_size()) return FIDO_ARGUMENT;
    if(s->shared || s->busy || !s->registered) return FIDO_STATE;
    byte buf[SRV],*p=buf;
    PUT(s->site->rp); PUT(s->uid); PUT(s->cid); PUT(s->site->pk); PUT(s->site->sk);
    PUT(s->device_pk); PUT(s->reference);
    put64(p,s->count); p+=8;
    *p++=s->site->dual; *p++=s->registered; *p++=s->site->threshold>>8; *p=s->site->threshold;
    return seal('S',buf,SRV,key,g,out,NULL);
}
FidoStatus server_load(Server *s,const byte key[32],uint64_t g,const byte *in,size_t n) {
    if(!s || !key || !in || n!=server_blob_size()) return FIDO_ARGUMENT;
    if(s->shared || s->busy || s->registered) return FIDO_STATE;
    byte buf[SRV],*p=buf;
    if(seal('S',buf,SRV,key,g,NULL,in)!=FIDO_OK) return FIDO_DENIED;
    if(sodium_memcmp(s->site->rp,p,32) || s->site->dual!=buf[SRV-4] ||
       s->site->threshold!=256u*buf[SRV-2]+buf[SRV-1]) {
        sodium_memzero(buf,sizeof buf);
        return FIDO_DENIED;
    }
    p+=32;
    GET(s->uid); GET(s->cid); GET(s->site->pk); GET(s->site->sk);
    GET(s->device_pk); GET(s->reference);
    s->count=get64(p);
    s->registered=true;
    sodium_memzero(buf,sizeof buf);
    return FIDO_OK;
}

size_t site_blob_size(void) { return SITE+EXTRA; }
size_t account_blob_size(void) { return ACCOUNT+EXTRA; }

FidoStatus site_save(const FidoSite *site,const byte key[32],uint64_t g,byte *out,size_t n) {
    if(!site || !key || !out || n!=site_blob_size()) return FIDO_ARGUMENT;
    byte buf[SITE],*p=buf;
    PUT(site->rp); PUT(site->pk); PUT(site->sk);
    *p++=site->dual; *p++=site->threshold>>8; *p=site->threshold;
    return seal('P',buf,SITE,key,g,out,NULL);
}
FidoSite *site_restore(const char *rp,bool dual,unsigned threshold,const byte key[32],
                       uint64_t g,const byte *in,size_t n) {
    if(!rp || !*rp || threshold>512 || !key || !in || n!=site_blob_size()) return NULL;
    byte buf[SITE],*p=buf;
    if(seal('P',buf,SITE,key,g,NULL,in)!=FIDO_OK) return NULL;
    FidoSite *site=site_new(rp,false,threshold);
    if(site && !sodium_memcmp(site->rp,buf,32) && dual==buf[SITE-3] &&
       threshold==256u*buf[SITE-2]+buf[SITE-1]) {
        site->dual=dual;
        p+=32; GET(site->pk); GET(site->sk);
    } else {
        site_free(site);
        site=NULL;
    }
    sodium_memzero(buf,sizeof buf);
    return site;
}

/* Bind each account record to its site's public identity and policy. */
static void site_id(byte out[32],const FidoSite *site) {
    byte policy[3]={site->dual,site->threshold>>8,site->threshold};
    crypto_generichash_state h;
    crypto_generichash_init(&h,NULL,0,32);
    crypto_generichash_update(&h,site->rp,32);
    crypto_generichash_update(&h,site->pk,PK);
    crypto_generichash_update(&h,policy,sizeof policy);
    crypto_generichash_final(&h,out,32);
}
FidoStatus account_save(const Server *s,const byte key[32],uint64_t g,byte *out,size_t n) {
    if(!s || !key || !out || n!=account_blob_size()) return FIDO_ARGUMENT;
    if(!s->shared || s->busy || !s->registered) return FIDO_STATE;
    byte buf[ACCOUNT],*p=buf;
    site_id(p,s->site); p+=32;
    PUT(s->uid); PUT(s->cid); PUT(s->device_pk); PUT(s->reference);
    put64(p,s->count);
    return seal('A',buf,ACCOUNT,key,g,out,NULL);
}
FidoStatus account_load(Server *s,const byte key[32],uint64_t g,const byte *in,size_t n) {
    if(!s || !key || !in || n!=account_blob_size()) return FIDO_ARGUMENT;
    if(!s->shared || s->busy || s->registered) return FIDO_STATE;
    byte buf[ACCOUNT],id[32],*p=buf;
    if(seal('A',buf,ACCOUNT,key,g,NULL,in)!=FIDO_OK) return FIDO_DENIED;
    site_id(id,s->site);
    if(sodium_memcmp(buf,id,32)) { sodium_memzero(buf,sizeof buf); return FIDO_DENIED; }
    p+=32;
    GET(s->uid); GET(s->cid); GET(s->device_pk); GET(s->reference);
    s->count=get64(p);
    s->registered=true;
    sodium_memzero(buf,sizeof buf);
    return FIDO_OK;
}
