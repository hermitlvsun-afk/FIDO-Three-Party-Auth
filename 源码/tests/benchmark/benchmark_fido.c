#include <string.h>
#include "core.h"
#include "fido.h"
#include <inttypes.h>
#include <assert.h>
#include <stdio.h>
#include <sodium.h>
#include <oqs/oqs.h>
#include <time.h>

static const char rp[] = "example.org", pin[] = "123456";

static bool simulated(void *ctx,const char *name,bool enroll) {
    (void)ctx; (void)name; (void)enroll;
    return true;
}
static bool run(Server *s,Device *d,const char *name,const char *pw,const byte *tb,
                bool enroll,const byte *feature,Timings *times) {
    return transact(s,d,name,pw,tb,32,enroll,feature,feature?BIO:0,times)==FIDO_OK;
}
static void trial(bool dual, int index) {
    byte fp[32];
    Device *d=device_issue(simulated,NULL,fp);
    assert(d);
    Server s;
    Timings reg, login;
    byte tb[32], sample[BIO] = {0};
    byte *feature = dual ? sample : NULL;
    assert(init_server(&s, rp, dual, 150));
    uint64_t start = now();
    assert(provision(d, fp, pin)==FIDO_OK);
    uint64_t setup_ns = now() - start;
    randombytes_buf(tb, 32);
    if (index == -1) {
        assert(!run(&s,d,rp,"999999",tb,true,feature,NULL));
        assert(!s.registered && !d->device.registered);
    }
    assert(run(&s,d,rp,pin,tb,true,feature,&reg));
    randombytes_buf(tb, 32);
    if (index == -1) {
        assert(!run(&s,d,rp,"999999",tb,false,feature,NULL));
        assert(!run(&s,d,"wrong.org",pin,tb,false,feature,NULL));
        if (dual) {
            assert(!run(&s,d,rp,pin,tb,false,NULL,NULL));
            memset(sample, 255, BIO);
            assert(!run(&s,d,rp,pin,tb,false,sample,NULL));
            memset(sample, 0, BIO);
        }
        assert(s.count == 0 && d->device.count == (dual ? 1u : 0u));
    }
    assert(run(&s,d,rp,pin,tb,false,feature,&login));
    assert(s.count == d->device.count && s.count == (dual && index == -1 ? 2u : 1u) && !d->authorization.bound);
    if (index >= 0) {
        printf("%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n", index, dual,
               setup_ns, reg.challenge, reg.bind, reg.response, reg.verify,
               login.challenge, login.bind, login.response, login.verify,
               reg.token, reg.server, login.token, login.server);
    }
    device_free(d);
    clear_server(&s);
}

/* Reuse one registered credential per mode, matching the signature baseline.
 * Generate a fresh connection value and challenge for each authentication. */
typedef struct {
    Server server;
    Authenticator token;
    Session session;
    byte sample[BIO];
} WebState;

static void web_register(WebState *w,bool dual) {
    byte tb[32];
    Response r;
    assert(init_server(&w->server,rp,dual,150));
    randombytes_buf(tb,sizeof tb);
    assert(begin(&w->server,&w->session,tb,true));
    assert(respond(&w->token,rp,w->server.site->pk,&w->session.challenge,tb,true,
                   dual?w->sample:NULL,&r));
    assert(verify(&w->server,&w->session,&r));
    if(dual) memset(w->sample,0x03,sizeof w->sample);
}
static void web(WebState *w,int i) {
    Server *s=&w->server;
    bool dual=s->site->dual;
    Session *session=&w->session;
    Response r;
    byte tb[32];
    randombytes_buf(tb,sizeof tb);
    uint64_t token=0, start=now();
    assert(begin(s,session,tb,false));
    uint64_t ready=now(),sent;
    if (dual) {
        /* The client performs work both before and after the device. */
        assert(respond_measured(&w->token,rp,s->site->pk,&session->challenge,tb,true,
                                w->sample,&r,&token));
        sent=now();
    } else {
        /* Measure the short client phase directly. */
        assert(prepare_response(rp,&session->challenge,tb,true,NULL,&r));
        uint64_t prepared=now();
        assert(token_reply(&w->token,&session->challenge,NULL,&r,NULL));
        sent=now();
        token=sent-prepared;
    }
    assert(verify(s,session,&r));
    uint64_t end=now();
    assert(start && ready>=start && sent-ready>token && token && end>sent);
    if(i>=0) printf("%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
                    i,dual,token,sent-ready-token,ready-start+end-sent,end-start);
}
typedef struct { DeviceOp *op; size_t tx,rx; } Meter;
static FidoStatus measure(void *ctx,const FidoFrame *a,FidoFrame *b) {
    Meter *m=ctx;
    FidoStatus rc=device_step(m->op,a,b);
    if(rc==FIDO_OK) { m->tx+=a->len; m->rx+=b->len; }
    return rc;
}
/* The logical challenge excludes the adapter's site public key. */
static void profile(void) {
    printf("%d %d %d %d %d\n",FIDO_MLKEM,PK,SK,CT,BOX);
    for(int mode=0;mode<2;mode++) {
        byte fp[32],tb[32]={1},sample[BIO]={0};
        Device *d=device_issue(simulated,NULL,fp);
        Server *s=server_new(rp,mode,150);
        assert(d && s && provision(d,fp,pin)==FIDO_OK);
        for(int reg=1;reg>=0;reg--) {
            ServerOp *server=NULL;
            Meter m={0};
            FidoFrame a,b;
            assert(device_start(d,rp,reg,&m.op)==FIDO_OK);
            assert(server_start(s,tb,reg,&server,&a)==FIDO_OK);
            assert(client_respond(rp,reg,pin,fp,tb,mode?sample:NULL,mode?BIO:0,
                                  &a,measure,&m,&b)==FIDO_OK);
            assert(device_finish(m.op)==FIDO_OK);
            assert(server_finish(server,&b)==FIDO_OK);
            printf("%zu %zu %zu %zu\n",a.len-(mode?PK:0),m.tx,m.rx,b.len);
        }
        device_free(d); server_free(s);
    }
}

int main(int argc,char **argv) {
    assert(sodium_init() >= 0);
    OQS_init();
    if(argc==2 && !strcmp(argv[1],"--clock")) {
        puts(FIDO_CLOCK_LABEL); OQS_destroy(); return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--profile")) {
        profile(); OQS_destroy(); return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--web")) {
        puts("trial,dual,token_ns,client_ns,server_ns,total_ns");
        WebState modes[2]={0};
        web_register(&modes[0],false);
        web_register(&modes[1],true);
        for(int i=-30;i<1000;i++) {
            web(&modes[i%2==0],i);
            web(&modes[i%2!=0],i);
        }
        for(int i=0;i<2;i++) clear_server(&modes[i].server);
        sodium_memzero(modes,sizeof modes);
        OQS_destroy();
        return 0;
    }
    if(argc!=1) return 2;
    puts("trial,dual,setup_ns,reg_begin,reg_bind,reg_response,reg_verify,auth_begin,auth_bind,auth_response,auth_verify,reg_T,reg_S,auth_T,auth_S");
    for (int i = -30; i < 1000; i++) {
        trial(i % 2 == 0, i);
        trial(i % 2 != 0, i);
    }
    OQS_destroy();
}
