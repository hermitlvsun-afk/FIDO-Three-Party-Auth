/* Single- and dual-factor measurements. Each invocation is one independent batch. */
#include "core.h"
#include "fido.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <oqs/oqs.h>

enum { WARM = 30, RUNS = 200 };
#ifdef FIDO_BENCH_DUAL
/* A fixed synthetic pair at Hamming distance 128. */
static const byte reference[BIO] = {0};
static byte probe[BIO];
enum { DUAL = 1, FEATURE_BYTES = BIO };
#else
static const byte *const reference = NULL, *const probe = NULL;
enum { DUAL = 0, FEATURE_BYTES = 0 };
#endif
static const char rp[] = "example.org", pin[] = "123456";
static bool present(void *ctx, const char *name, bool reg) {
    (void)ctx; (void)name; (void)reg;
    return true;
}

static void print_timing(Timings t) {
    printf(",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64,
           t.challenge,t.bind,t.response,t.verify,t.token,t.server);
}

static void combined(int i) {
    byte fp[32], tb[32];
    Device *d = device_issue(present,NULL,fp);
    Server *s = server_new(rp,DUAL,150);
    assert(d && s);
    Timings reg,auth;
    uint64_t start = now();
    assert(provision(d,fp,pin)==FIDO_OK);
    uint64_t setup = now()-start;
    randombytes_buf(tb,sizeof tb);
    assert(transact(s,d,rp,pin,tb,32,true,reference,FEATURE_BYTES,&reg)==FIDO_OK);
    randombytes_buf(tb,sizeof tb);
    assert(transact(s,d,rp,pin,tb,32,false,probe,FEATURE_BYTES,&auth)==FIDO_OK);
    if(i>=0) {
        printf("trial,%d,%" PRIu64,i,setup);
        print_timing(reg); print_timing(auth); putchar('\n');
    }
    device_free(d); server_free(s);
}

typedef struct {
    Server s;
    Authenticator t;
    Session sess;
    Response response;
    byte tb[32];
} Item;

/* Time each role over n real sessions. No subtraction of nested token times
 * for the short single-factor client stage. Registration precedes timing. */
static void standalone(size_t n) {
    Item *v = calloc(n,sizeof *v);
    assert(v);
    for(size_t i=0;i<n;++i) {
        Item *a=v+i;
        assert(init_server(&a->s,rp,DUAL,150));
        randombytes_buf(a->tb,32);
        assert(begin(&a->s,&a->sess,a->tb,true));
        assert(respond(&a->t,rp,a->s.site->pk,&a->sess.challenge,a->tb,true,reference,&a->response));
        assert(verify(&a->s,&a->sess,&a->response));
        randombytes_buf(a->tb,32);
    }
    uint64_t t0=now();
    for(size_t i=0;i<n;++i) assert(begin(&v[i].s,&v[i].sess,v[i].tb,false));
    uint64_t t1=now();
#ifdef FIDO_BENCH_DUAL
    /* The client performs KEM operations before and after token_reply.
     * Measure the full response and accumulate the nested device time. */
    uint64_t token=0;
    for(size_t i=0;i<n;++i) {
        Item *a=v+i;
        assert(respond_measured(&a->t,rp,a->s.site->pk,&a->sess.challenge,
                                  a->tb,true,probe,&a->response,&token));
    }
    uint64_t t3=now();
    assert(token && t3-t1>token);
    uint64_t client=t3-t1-token;
#else
    for(size_t i=0;i<n;++i)
        assert(prepare_response(rp,&v[i].sess.challenge,v[i].tb,true,NULL,&v[i].response));
    uint64_t t2=now();
    for(size_t i=0;i<n;++i)
        assert(token_reply(&v[i].t,&v[i].sess.challenge,NULL,&v[i].response,NULL));
    uint64_t t3=now();
    uint64_t client=t2-t1, token=t3-t2;
#endif
    for(size_t i=0;i<n;++i) assert(verify(&v[i].s,&v[i].sess,&v[i].response));
    uint64_t t4=now();
    assert(t0 && t1>t0 && client && token && t4>t3);
    if(n==RUNS)
        printf("web,%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
               n,t1-t0,client,token,t4-t3,t4-t0);
    for(size_t i=0;i<n;++i) clear_server(&v[i].s);
    sodium_memzero(v,n*sizeof *v);
    free(v);
}

typedef struct { DeviceOp *op; size_t req[2], rep[2], step; } Meter;
static FidoStatus forward(void *ctx,const FidoFrame *in,FidoFrame *out) {
    Meter *m=ctx;
    assert(m->step<2);
    FidoStatus rc=device_step(m->op,in,out);
    m->req[m->step]=in->len;
    m->rep[m->step++]=out->len;
    return rc;
}

static void profile(void) {
    byte fp[32], tb[32]={1};
    Device *d=device_issue(present,NULL,fp);
    FidoSite *site=site_new(rp,DUAL,150);
    Server *s=account_new(site);
    assert(d && s && provision(d,fp,pin)==FIDO_OK);
    for(int reg=1;reg>=0;--reg) {
        Meter m={0};
        ServerOp *srv=NULL;
        FidoFrame a,b;
        assert(device_start(d,rp,reg,&m.op)==FIDO_OK);
        assert(server_start(s,tb,reg,&srv,&a)==FIDO_OK);
        assert(client_respond(rp,reg,pin,fp,tb,reg?reference:probe,FEATURE_BYTES,&a,forward,&m,&b)==FIDO_OK);
        assert(device_finish(m.op)==FIDO_OK);
        assert(m.step==2 && server_finish(srv,&b)==FIDO_OK);
        printf("%s,%zu,%zu,%zu,%zu,%zu,%zu\n",reg?"reg":"auth",
               a.len,m.req[0],m.rep[0],m.req[1],m.rep[1],b.len);
    }
    size_t first=device_records_size(d);
    assert(device_select(d,1)==FIDO_OK);
    printf("sizes,%d,%d,%d,%d,%zu,%zu,%zu,%zu,%zu\n",FIDO_MLKEM,PK,SK,CT,
           first,device_records_size(d)-first,site_blob_size(),account_blob_size(),server_blob_size());
    server_free(s); site_free(site); device_free(d);
}

int main(void) {
    assert(fido_init()==FIDO_OK);
    struct timespec resolution;
    assert(clock_getres(FIDO_CLOCK,&resolution)==0);
    uint64_t step=UINT64_MAX,last=now();
    for(int i=0;i<100000;++i) {
        uint64_t t=now();
        if(t>last && t-last<step) step=t-last;
        last=t;
    }
    assert(step!=UINT64_MAX);
    printf("clock,%s,%ld,%" PRIu64 "\n",FIDO_CLOCK_LABEL,resolution.tv_nsec,step);
#ifdef FIDO_BENCH_DUAL
    memset(probe, 0x03, sizeof probe);
#endif
    profile();
    for(int i=-WARM;i<RUNS;++i) combined(i);
    standalone(WARM); standalone(RUNS);
    OQS_destroy();
    return 0;
}
