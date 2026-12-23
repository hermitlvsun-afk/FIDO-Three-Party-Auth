#include "fido.h"
#include "webauthn.h"  /* PK, CT and BOX for the selected build */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static bool present(void *ctx,const char *rp,bool enroll) {
    (void)enroll;
    return *(bool *)ctx && (!strcmp(rp,"example.org") || !strcmp(rp,FIDO_SETUP_CONTEXT));
}
static size_t relay(void *ctx,MessageKind k,const uint8_t *tx,uint8_t *rx,size_t n) {
    size_t *lengths=ctx;
    lengths[k]=n;
    memcpy(rx,tx,n);
    return n;
}
static void exercise(bool dual) {
    bool up=false;
    uint8_t fp[32];
    Device *d=device_issue(present,&up,fp);
    Server *s=server_new("example.org",dual,150);
    uint8_t channel[32]={1},v[64]={0};
    size_t lengths[MESSAGE_COUNT]={0};
    assert(device_transport(d,relay,lengths)==FIDO_OK);
    assert(s && d && provision(d,fp,"123456")==FIDO_PRESENCE);
    up=true;
    assert(provision(d,fp,"123456")==FIDO_OK);
    up=false;
#define RUN(reg,pw) transact(s,d,"example.org",pw,channel,32,reg,dual?v:NULL,dual?64:0,NULL)
    assert(RUN(true,"123456")==FIDO_PRESENCE);
    up=true;
    assert(RUN(true,"123456")==FIDO_OK);
    assert(lengths[TEMPO_REQUEST]==1312 && lengths[TEMPO_REPLY]==1152);
    const size_t challenge_base = 98 + (dual ? 32 : 0);
    const size_t response_base = 171 + (dual ? BOX : 0);
    assert(lengths[CHALLENGE] == challenge_base);
    assert(lengths[RESPONSE] == response_base + PK);
    assert(RUN(true,"123456")==FIDO_STATE);
    if(dual) {
        memset(v,255,18);
        v[18]=254;
        assert(RUN(false,"123456")==FIDO_DENIED);
        v[18]=252;
    }
    assert(RUN(false,"123456")==FIDO_OK);
    assert(lengths[CHALLENGE] == challenge_base + CT);
    assert(lengths[RESPONSE] == response_base + 32);
    uint8_t dk[32]={2},sk[32]={3};
    size_t dn=device_blob_size(),sn=server_blob_size();
    uint8_t *db=malloc(dn),*sb=malloc(sn);
    assert(db && sb);
    assert(device_save(d,dk,1,db,dn)==FIDO_OK);
    assert(server_save(s,sk,1,sb,sn)==FIDO_OK);
    device_free(d); server_free(s);
    d=device_new(present,&up); s=server_new("example.org",dual,150);
    assert(device_load(d,dk,2,db,dn)==FIDO_DENIED);
    assert(server_load(s,sk,2,sb,sn)==FIDO_DENIED);
    assert(device_load(d,dk,1,db,dn)==FIDO_OK);
    assert(server_load(s,sk,1,sb,sn)==FIDO_OK);
    free(db); free(sb);
    assert(RUN(false,"123456")==FIDO_OK);
    for(int i=0;i<8;i++) assert(RUN(false,"987654")==FIDO_DENIED);
    assert(RUN(false,"123456")==FIDO_LOCKED);
    device_free(d);
    server_free(s);
}
static void configured_only(void) {
    bool up = true;
    uint8_t fp[32], key[32] = {1}, skey[32] = {2};
    Device *d = device_issue(present, &up, fp);
    Server *s = server_new("example.org", false, 150);
    size_t dn = device_blob_size(), sn = server_blob_size();
    uint8_t *db = malloc(dn), *sb = malloc(sn);
    assert(d && s && db && sb);
    assert(device_save(d, key, 1, db, dn) == FIDO_STATE);
    assert(provision(d, fp, "123456") == FIDO_OK);
    assert(device_save(d, key, 1, db, dn) == FIDO_OK);
    assert(server_save(s, skey, 1, sb, sn) == FIDO_STATE);
    device_free(d);
    d = device_new(present, &up);
    assert(d && device_load(d, key, 1, db, dn) == FIDO_OK);
    uint8_t channel[32] = {1};
    assert(transact(s, d, "example.org", "123456", channel, 32, true,
                    NULL, 0, NULL) == FIDO_OK);
    free(db); free(sb);
    device_free(d); server_free(s);
}
int main(void) {
    assert(fido_init()==FIDO_OK && !device_new(NULL,NULL));
    configured_only();
    exercise(false);
    exercise(true);
    puts("Public API integration passed");
}
