/* 在同一进程按交互顺序执行三方接口，分别测量每个接口的计算时间。 */
#include "measure.h"
#include <openssl/evp.h>

void emit(Index i, const char *mode, const char *name, const char *action, const Sample *m) {
    if (!i.batch) return;
    printf("%s,%s,%s,%d,%d,%d,%s,%" PRIu64 ",%" PRIu64,
           i.full ? "combined" : "authentication",mode,name,i.batch,i.round,i.position,action,
           m->ctr_t,m->ctr_s);
    for (int n=0;n<N_TIMES;n++) printf(",%" PRIu64,m->ns[n]);
    printf(",%zu,%zu,%zu,%zu,%zu,%zu,%zu\n",m->setup,m->bind,m->tag,
           m->challenge,m->command,m->answer,m->response);
}

static bool touch(void) { return true; }

static void measure(Index i, Device *d, Account *s, int rank, bool reg, unsigned step) {
    static const char *names[]={"ML-KEM-512","ML-KEM-768","ML-KEM-1024"};
    Sample m={0};
    const char *pin="123456";
    bool dual=d->dual, first_ok=false, accepted=false;
    byte offer[POINT], k[32], confirm[32], bs_c[32], bs_t[32], tag[32], tb[32], feature[BIO_BYTES];
    PinRecord record;
    Pending pending;
    Reply reply;
    Session session;
    Client client={0};
    Frame challenge,cmd,answer,response;
    EVP_PKEY *boot;
    randombytes_buf(tb,sizeof tb);
    memset(feature,reg ? 0 : 3,sizeof feature);
    TIME(CLOCK_PAIR,(void)0);
    if (dual && reg) TRY(SITE,project_mlkem_1024_keypair(s->site_pk,s->site_sk)==0);
    if (i.full) {
        TIME(REBOOT,boot=device_reboot());
        CHECK(boot!=NULL);
        if (reg) {
            TRY(OFFER,setup_offer(boot,offer));
            TRY(SETUP_C,setup_client(offer,pin,&record));
            TRY(SETUP_T,setup_device(d,boot,&record));
            m.setup=sizeof offer+sizeof record;
        }
        EVP_PKEY_free(boot);

        TRY(START,bind_start(&pending,pin));
        Request request=pending.request; /* bind_finish 会清空 pending。 */
        TRY(BIND_T,bind_device(d,&request,&reply,k));
        TIME(FINISH,bind_finish(&pending,&reply,confirm,bs_c));
        TRY(CONFIRM,bind_confirm(k,&request,&reply,confirm,bs_t));
        CHECK(sodium_memcmp(bs_c,bs_t,32)==0);
        m.bind=sizeof request+sizeof reply+sizeof confirm;
        m.tag=sizeof tag;
    }

    TRY(CHALLENGE,server_challenge(s,reg,false,tb,&session,&challenge));
    TRY(COMMAND,client_command(&client,reg,dual,tb,&challenge,&cmd));
    if (i.full) {
        TIME(AUTH,auth(bs_c,&cmd,tag));
        TRY(VALIDATE,validate(bs_t,&cmd,tag,touch));
    }
    TRY(DEVICE,device_reply(d,reg,&cmd,NULL,&answer));
    TRY(RESPONSE,client_response(&client,reg,&answer,dual ? s->site_pk : NULL,
                                 dual ? feature : NULL,&response));
    TIME(VERIFY,accepted=server_verify(s,reg,&session,&response,&first_ok));
    CHECK(first_ok && accepted && s->alg.kem==rank && d->alg.kem==rank);
    m.ctr_t=counter(d->count);
    m.ctr_s=counter(s->count);
    CHECK(m.ctr_t==step && m.ctr_s==step);
    sodium_memzero(&client,sizeof client);
    sodium_memzero(&session,sizeof session);
    m.challenge=challenge.len;
    m.command=cmd.len;
    m.answer=answer.len;
    m.response=response.len;
    emit(i,dual ? "dual" : "single",names[rank-2],reg ? "register" : "login",&m);
}

static void configure(int group, Device *d, Account *s) {
    int rank=2+group/2;
    *d=(Device){.dual=group%2};
    *s=(Account){.dual=d->dual};
    /* 只在测量程序中将目标参数移至候选列表首位。 */
    s->policy=(Offers){.pair={{4,HMAC512_256},{3,HMAC512_256},{2,HMAC512_256}}};
    Algorithm first=s->policy.pair[0];
    s->policy.pair[0]=s->policy.pair[4-rank];
    s->policy.pair[4-rank]=first;
}

/* 认证对照：每组使用一份已登记凭据，逐轮检查两端递增的计数值。 */
static void authentication(int rounds, bool warm) {
    static const char *sig[]={
        OQS_SIG_alg_dilithium_2, OQS_SIG_alg_dilithium_3, OQS_SIG_alg_dilithium_5,
        OQS_SIG_alg_falcon_512, OQS_SIG_alg_falcon_1024,
        OQS_SIG_alg_sphincs_shake_128f_simple, OQS_SIG_alg_sphincs_shake_192f_simple,
        OQS_SIG_alg_sphincs_shake_256f_simple
    };
    enum { SIGS=sizeof sig/sizeof *sig, GROUPS=6+SIGS };
    Device d[6];
    Account s[6];
    SignatureRecord *r[SIGS];
    for (int g=0;g<6;g++) {
        configure(g,&d[g],&s[g]);
        /* batch=0，预先登记凭据的耗时不写入认证数据。 */
        measure((Index){0},&d[g],&s[g],2+g/2,true,0);
    }
    for (int g=0;g<SIGS;g++) r[g]=enroll_signature(sig[g]);
    for (int n=0;n<rounds;n++) {
        for (int j=0;j<GROUPS;j++) {
            int g=(n+j)%GROUPS;
            Index i={warm ? 0 : n/100+1,n%100+1,j+1,false};
            if (g<6) measure(i,&d[g],&s[g],2+g/2,false,n+1);
            else signature_login(i,r[g-6],n+1);
        }
        if (n%100==99) {
            CHECK(fflush(stdout)==0 && !ferror(stdout));
            fprintf(stderr,"authentication %d / 10 OK\n",1+n/100);
        }
    }
    for (int g=0;g<SIGS;g++) close_signature(r[g]);
    sodium_memzero(d,sizeof d);
    sodium_memzero(s,sizeof s);
}

/* 组合实验：每轮先注册新凭据，再模拟认证器重启，用同一凭据登录。 */
static void combined(int rounds, bool warm) {
    for (int n=0;n<rounds;n++) {
        for (int j=0;j<6;j++) {
            int g=(n+j)%6;
            Index i={warm ? 0 : n/100+1,n%100+1,j+1,true};
            Device d;
            Account s;
            configure(g,&d,&s);
            measure(i,&d,&s,2+g/2,true,0);
            measure(i,&d,&s,2+g/2,false,1);
            sodium_memzero(&d,sizeof d);
            sodium_memzero(&s,sizeof s);
        }
        if (n%100==99) {
            CHECK(fflush(stdout)==0 && !ferror(stdout));
            fprintf(stderr,"combined %d / 10 OK\n",1+n/100);
        }
    }
}

int main(int argc, char **argv) {
    bool smoke=argc==2 && !strcmp(argv[1],"--smoke");
    if (argc!=1 && !smoke) { fputs("usage: api-bench [--smoke]\n",stderr); return 2; }
    CHECK(sodium_init()>=0);
    OQS_init();
    puts("experiment,mode,credential,batch,round,position,action,ctr_T,ctr_S,clock_ns,"
         "reboot_ns,offer_ns,setup_client_ns,setup_device_ns,site_ns,bind_start_ns,bind_device_ns,"
         "bind_finish_ns,bind_confirm_ns,auth_ns,validate_ns,challenge_ns,command_ns,"
         "device_ns,response_ns,verify_ns,setup_B,bind_B,tag_B,challenge_B,command_B,"
         "answer_B,response_B");
    if (!smoke) authentication(20,true);
    authentication(smoke ? 1 : 1000,false);
    if (!smoke) combined(20,true);
    combined(smoke ? 1 : 1000,false);
    OQS_destroy();
    CHECK(fflush(stdout)==0 && !ferror(stdout));
    return 0;
}
