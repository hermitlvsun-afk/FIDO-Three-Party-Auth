/*
 * Local integration example. Start server, device and client
 * separately with the same fresh, private directory and factor mode.
 * The directory simulates trusted provisioning. PIN, presence and channel
 * binding are test inputs. No persistent accounts or crash recovery.
 * The device saves its credential locally. Only the client receives RESULT.
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "fido.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <time.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char site[] = "example.org";
static const uint8_t channel[32] = {1};
enum { START=1, READY, OPEN, CHALLENGE_FRAME, BIND_REQ, BIND_REP,
       COMMAND, TOKEN_REPLY, RESPONSE_FRAME, RESULT, CANCEL,
       OFFER, KEM, PROOF, TOUCH, TOUCHED, RECORD, RECEIPT };
typedef struct { int input,output; } Pipe;
typedef struct { Pipe fd; unsigned turn; } Link;

static void stop(const char *reason) {
    fprintf(stderr, "roles_ipc: %s\n", reason);
    exit(EXIT_FAILURE);
}
static void check(bool ok, const char *reason) { if (!ok) stop(reason); }

/* Only the creating process removes its names. Block shutdown signals
 * between exclusive creation and recording ownership. */
enum { SERVER_IN=1, SERVER_OUT=2, DEVICE_IN=4, DEVICE_OUT=8, FINGERPRINT=16 };
static volatile sig_atomic_t owned, awaiting;
static sigset_t shutdown_signals;
static unsigned timeout_seconds=60;
#define REG_UNKNOWN "registration result unknown; check the account before retrying"
#define LOGIN_UNKNOWN "login result unknown; check the account before retrying"

static void cleanup(void) {
    if (owned&SERVER_IN) unlink("server.in");
    if (owned&SERVER_OUT) unlink("server.out");
    if (owned&DEVICE_IN) unlink("device.in");
    if (owned&DEVICE_OUT) unlink("device.out");
    if (owned&FINGERPRINT) unlink("device.fp");
}
static void interrupted(int sig) {
    /* Use only async-signal-safe calls, including during a blocked FIFO open. */
    cleanup();
#define SAY(s) (void)write(STDERR_FILENO,"roles_ipc: " s "\n",sizeof("roles_ipc: " s "\n")-1)
    if (awaiting==1) SAY(REG_UNKNOWN);
    else if (awaiting==2) SAY(LOGIN_UNKNOWN);
    else if (sig==SIGALRM) SAY("IPC timeout waiting for peer");
    else SAY("IPC interrupted");
#undef SAY
    _exit(sig==SIGALRM ? 124 : 128+sig);
}
static void install_deadlines(void) {
    const char *value=getenv("FIDO_IPC_TIMEOUT");
    if (value) {
        char *end;
        unsigned long n=strtoul(value,&end,10);
        check(n>=1 && n<=3600 && !*end,"FIDO_IPC_TIMEOUT must be 1 to 3600 seconds");
        timeout_seconds=(unsigned)n;
    }
    check(atexit(cleanup)==0,"exit handler");
    int signals[]={SIGALRM,SIGINT,SIGHUP,SIGTERM};
    sigemptyset(&shutdown_signals);
    for (size_t i=0;i<sizeof signals/sizeof *signals;++i)
        sigaddset(&shutdown_signals,signals[i]);
    struct sigaction action={0};
    action.sa_handler=interrupted;
    action.sa_mask=shutdown_signals;
    for (size_t i=0;i<sizeof signals/sizeof *signals;++i)
        check(sigaction(signals[i],&action,NULL)==0,"signal handler");
    alarm(timeout_seconds);
}
static int create_name(const char *name,sig_atomic_t bit) {
    sigset_t old;
    check(sigprocmask(SIG_BLOCK,&shutdown_signals,&old)==0,"block signals");
    int fd=bit==FINGERPRINT ? open(name,O_WRONLY|O_CREAT|O_EXCL,0600) : mkfifo(name,0600);
    if (fd>=0) owned|=bit;
    check(sigprocmask(SIG_SETMASK,&old,NULL)==0,"restore signals");
    check(fd>=0,"use a fresh private directory");
    return fd;
}
/* Keep timer setup outside the timed client path and bound long runs in
 * blocks of 32 exchanges, avoiding a separate poll on every frame. */
static void round_deadline(void) {
    static unsigned round;
    if (round++%32==0) alarm(timeout_seconds);
}

static bool write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p=buf;
    while (n) {
        ssize_t k=write(fd,p,n);
        if (k<0 && errno==EINTR) continue;
        if (k<=0) return false;
        n-=(size_t)k; p+=k;
    }
    return true;
}
static bool read_all(int fd, void *buf, size_t n) {
    uint8_t *p=buf;
    while (n) {
        ssize_t k=read(fd,p,n);
        if (k<0 && errno==EINTR) continue;
        if (k<=0) return false;
        n-=(size_t)k; p+=k;
    }
    return true;
}
/* Private local IPC envelope: type (1 byte), length (2, big endian), payload. */
static void put(Pipe fd, int type, const void *data, size_t n) {
    check(n<=8192,"frame too large");
    uint8_t h[3]={(uint8_t)type,(uint8_t)(n>>8),(uint8_t)n};
    check(write_all(fd.output,h,3) && write_all(fd.output,data,n),"send failed");
}
static int get(Pipe fd, FidoFrame *f) {
    uint8_t h[3];
    if (!read_all(fd.input,h,3)) return -1;
    f->len=(size_t)h[1]*256+h[2];
    if (f->len>sizeof f->data || !read_all(fd.input,f->data,f->len)) return -1;
    return h[0];
}
static void expect(Pipe fd,int type,FidoFrame *f) {
    check(get(fd,f)==type,"missing or unexpected message");
}
static void publish(const char *name,const uint8_t key[32]) {
    int fd=create_name(name,FINGERPRINT);
    check(fd>=0 && write_all(fd,key,32) && close(fd)==0,"use a fresh private directory");
}
static void lookup(const char *name,uint8_t key[32]) {
    int fd=open(name,O_RDONLY|O_NOFOLLOW);
    check(fd>=0 && read_all(fd,key,32) && close(fd)==0,"missing trusted record");
}
static int open_fifo(const char *name,int mode) {
    struct stat st;
    int fd=open(name,mode|O_NOFOLLOW);
    check(fd>=0 && fstat(fd,&st)==0 && S_ISFIFO(st.st_mode) &&
          st.st_uid==getuid() && !(st.st_mode&0077),"invalid FIFO or peer not ready");
    return fd;
}
static Pipe endpoint(const char *name,bool owner) {
    char req[40],rep[40];
    snprintf(req,sizeof req,"%s.in",name);
    snprintf(rep,sizeof rep,"%s.out",name);
    Pipe p;
    if (owner) {
        bool device=!strcmp(name,"device");
        sig_atomic_t input=device?DEVICE_IN:SERVER_IN,output=device?DEVICE_OUT:SERVER_OUT;
        create_name(req,input);
        create_name(rep,output);
        printf("%s ready\n",name);
        p.input=open_fifo(req,O_RDONLY);
        p.output=open_fifo(rep,O_WRONLY);
        check(unlink(req)==0,"remove request FIFO");
        owned&=~input;
        check(unlink(rep)==0,"remove reply FIFO");
        owned&=~output;
    } else {
        p.output=open_fifo(req,O_WRONLY);
        p.input=open_fifo(rep,O_RDONLY);
    }
    return p;
}
static void disconnect(Pipe p) {
    close(p.input);
    close(p.output);
}
static bool request_ok(const FidoFrame *f,bool dual) {
    return f->len==sizeof site+1 && f->data[0]<=1 && f->data[1]==dual &&
           !memcmp(f->data+2,site,sizeof site-1);
}
static void serve(bool dual,bool drop_result) {
    Server *s=server_new(site,dual,dual?150:0);
    bool logged_in=false;
    check(s!=NULL,"account creation");
    Pipe fd=endpoint("server",true);
    for (;;) {
        round_deadline();
        FidoFrame msg,challenge;
        int kind=get(fd,&msg);
        if (kind<0) break;
        check(kind==OPEN && request_ok(&msg,dual),"bad open");
        bool reg=msg.data[0]!=0;
        ServerOp *op=NULL;
        check(server_start(s,channel,reg,&op,&challenge)==FIDO_OK,"server_start");
        put(fd,CHALLENGE_FRAME,challenge.data,challenge.len);
        kind=get(fd,&msg);
        if (kind!=RESPONSE_FRAME) {
            server_finish(op,NULL);
            puts("server: cancelled before response");
            break;
        }
        uint8_t accepted=server_finish(op,&msg)==FIDO_OK;
        if(reg || !logged_in || !accepted) printf("server_finish accepted=%u\n",(unsigned)accepted);
        if(!reg) logged_in=true;
        if (reg && drop_result) {
            puts("server: registration result not returned");
            break;
        }
        put(fd,RESULT,&accepted,1);
    }
    server_free(s);
    disconnect(fd);
}
static bool simulated_presence(void *ctx,const char *rp,bool reg) {
    (void)ctx; (void)rp; (void)reg;
    return true;
}
/* No PIN in the device process. TOUCH and TOUCHED are local controls
 * between proof verification and delivery of the encrypted record. */
static void configure_device(Device *d,Pipe fd) {
    SetupDevice *op=NULL;
    FidoFrame in,out;
    check(setup_device_start(d,&op,&out)==FIDO_OK,"setup_device_start");
    put(fd,OFFER,out.data,out.len);
    if(get(fd,&in)!=KEM || setup_device_step(op,&in,&out)!=FIDO_OK) goto cancel;
    put(fd,PROOF,out.data,out.len);
    if(get(fd,&in)!=TOUCH || in.len || setup_device_confirm(op)!=FIDO_OK) goto cancel;
    put(fd,TOUCHED,NULL,0);
    if(get(fd,&in)!=RECORD || setup_device_step(op,&in,&out)!=FIDO_OK) goto cancel;
    check(setup_device_finish(op)==FIDO_OK,"setup_device_finish");
    puts("device: PIN configured");
    put(fd,RECEIPT,out.data,out.len);
    return;
cancel:
    setup_device_finish(op);
    stop("device setup interrupted");
}
static void configure_client(Pipe fd,const uint8_t fp[32],const char *pin) {
    SetupClient *op=NULL;
    FidoFrame in,out;
    check(setup_client_start(fp,pin,&op)==FIDO_OK,"setup_client_start");
    if(get(fd,&in)!=OFFER || setup_client_step(op,&in,&out)!=FIDO_OK) goto cancel;
    put(fd,KEM,out.data,out.len);
    if(get(fd,&in)!=PROOF || setup_client_step(op,&in,&out)!=FIDO_OK) goto cancel;
    put(fd,TOUCH,NULL,0);
    if(get(fd,&in)!=TOUCHED || in.len) goto cancel;
    put(fd,RECORD,out.data,out.len);
    check(setup_client_finish(op,get(fd,&in)==RECEIPT?&in:NULL)==FIDO_OK,
          "device setup unconfirmed");
    puts("setup OK");
    return;
cancel:
    setup_client_finish(op,NULL);
    stop("client setup interrupted");
}
static void token(bool dual) {
    uint8_t fp[32];
    Device *d=device_issue(simulated_presence,NULL,fp);
    check(d!=NULL,"device_issue");
    publish("device.fp",fp);
    Pipe fd=endpoint("device",true);
    alarm(timeout_seconds);
    configure_device(d,fd);
    bool logged_in=false;
    for (;;) {
        round_deadline();
        FidoFrame in,out;
        int kind=get(fd,&in);
        if (kind<0) break;
        check(kind==START && request_ok(&in,dual),"invalid start");
        bool reg=in.data[0]!=0;
        DeviceOp *op=NULL;
        check(device_start(d,site,reg,&op)==FIDO_OK,"device_start");
        put(fd,READY,NULL,0);
        if (get(fd,&in)!=BIND_REQ || device_step(op,&in,&out)!=FIDO_OK) {
            device_finish(op);
            stop("device binding interrupted");
        }
        put(fd,BIND_REP,out.data,out.len);
        if (get(fd,&in)!=COMMAND || device_step(op,&in,&out)!=FIDO_OK) {
            device_finish(op);
            stop("device command interrupted");
        }
        /* Local completion precedes transmission. Persist d here if required. */
        check(device_finish(op)==FIDO_OK,"device_finish");
        if(reg || !logged_in) puts(reg?"device: credential saved":"device: counter updated");
        if(!reg) logged_in=true;
        put(fd,TOKEN_REPLY,out.data,out.len);
    }
    device_free(d);
    disconnect(fd);
}
static FidoStatus exchange(void *ctx,const FidoFrame *in,FidoFrame *out) {
    Link *link=ctx;
    unsigned turn=link->turn++;
    if (turn>1) return FIDO_STATE;
    put(link->fd,turn?COMMAND:BIND_REQ,in->data,in->len);
    return get(link->fd,out)==(turn?TOKEN_REPLY:BIND_REP)?FIDO_OK:FIDO_DENIED;
}
static uint64_t now_ns(void) {
    struct timespec t;
#if defined(__APPLE__) || defined(CLOCK_MONOTONIC_RAW)
#ifdef FIDO_BENCH_REGISTER
#define FIDO_IPC_CLOCK "CLOCK_MONOTONIC_RAW"
#endif
    const clockid_t clock_id=CLOCK_MONOTONIC_RAW;
#else
#ifdef FIDO_BENCH_REGISTER
#define FIDO_IPC_CLOCK "CLOCK_MONOTONIC"
#endif
    const clockid_t clock_id=CLOCK_MONOTONIC;
#endif
    check(clock_gettime(clock_id,&t)==0,"clock_gettime");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}

static void run_client(bool drop,bool dual,unsigned repeat) {
    const char *pin="123456";
    uint8_t fp[32],reference[64]={0},probe[64];
    memset(probe,3,sizeof probe);
    lookup("device.fp",fp);
    Pipe t=endpoint("device",false),s=endpoint("server",false);
    alarm(timeout_seconds);
    configure_client(t,fp,pin);
    const unsigned warm=repeat?30:0, logins=repeat?warm+repeat:1;
    uint64_t *measurements=repeat?calloc(repeat,sizeof *measurements):NULL;
    check(!repeat || measurements!=NULL,"timing allocation");
    for(unsigned round=0;round<=logins;++round) {
        round_deadline();
        bool reg=round==0;
        const uint8_t *sample=dual?(reg?reference:probe):NULL;
        FidoFrame ready,challenge,response,result;
        uint8_t start[sizeof site+1]={(uint8_t)reg,(uint8_t)dual};
        memcpy(start+2,site,sizeof site-1);
        bool measured=repeat && round>warm;
#ifdef FIDO_BENCH_REGISTER
        if(reg) measured=true;
#endif
        uint64_t before=measured?now_ns():0;
        put(t,START,start,sizeof start);
        expect(t,READY,&ready);
        check(ready.len==0,"invalid ready");
        put(s,OPEN,start,sizeof start);
        expect(s,CHALLENGE_FRAME,&challenge);
        Link link={t,0};
        if(client_respond(site,reg,pin,fp,channel,sample,dual?sizeof probe:0,&challenge,
                          exchange,&link,&response)!=FIDO_OK) {
            put(s,CANCEL,NULL,0);
            stop("client_respond failed");
        }
        if(reg && drop) {
            /* Demonstrate loss of the sixth frame after local completion. */
            put(s,CANCEL,NULL,0);
            puts("registration response not submitted");
            break;
        }
        put(s,RESPONSE_FRAME,response.data,response.len);
        awaiting=reg?1:2;
        int kind=get(s,&result);
        uint64_t after=measured?now_ns():0;
        check(kind==RESULT && result.len==1 && result.data[0]<=1,
              reg?REG_UNKNOWN:LOGIN_UNKNOWN);
        awaiting=0;
        check(result.data[0]==1,reg?"registration rejected":"login rejected");
        if(measured) {
            check(after>before,"invalid IPC timing");
#ifdef FIDO_BENCH_REGISTER
            if(reg) printf("register_ns,%" PRIu64 "\n",after-before);
            else
#endif
            measurements[round-warm-1]=after-before;
        }
        if(reg) puts("register OK");
        if(round==logins) puts("login OK");
    }
    alarm(0);
    disconnect(t); disconnect(s);
    for(unsigned i=0;i<repeat;++i)
        printf("ipc_ns,%u,%" PRIu64 "\n",i,measurements[i]);
    free(measurements);
}

int main(int argc,char **argv) {
    struct stat st;
    setvbuf(stdout,NULL,_IOLBF,0);
    signal(SIGPIPE,SIG_IGN);
    umask(0077);
#ifdef FIDO_BENCH_REGISTER
    if (argc==2 && !strcmp(argv[1],"--clock")) {
        puts(FIDO_IPC_CLOCK);
        return 0;
    }
#endif
    if (argc==2 && !strcmp(argv[1],"--profile")) {
        printf("%u\n",fido_credential_profile());
        return 0;
    }
    check(argc>=3 && argc<=5,
          "usage: demo-roles_ipc --profile | server|server-drop-result|device|client|drop DIR [single|dual [REPEAT]]");
    bool dual=argc>=4 && !strcmp(argv[3],"dual");
    check(argc<4 || dual || !strcmp(argv[3],"single"),"expected single or dual");
    unsigned repeat=0;
    if(argc==5) {
        char *end;
        unsigned long count=strtoul(argv[4],&end,10);
        check(count>=1 && count<=1000000 && !*end && strcmp(argv[1],"drop"),
              "REPEAT must be 1 to 1000000, without drop");
        repeat=(unsigned)count;
    }
    check(chdir(argv[2])==0 && stat(".",&st)==0 && st.st_uid==getuid() &&
          !(st.st_mode&0077),"DIR must be a private directory owned by the current user");
    check(fido_init()==FIDO_OK,"initialization");
    install_deadlines();
    if(!strcmp(argv[1],"server")) serve(dual,false);
    else if(!strcmp(argv[1],"server-drop-result")) serve(dual,true);
    else if(!strcmp(argv[1],"device")) token(dual);
    else if(!strcmp(argv[1],"client") || !strcmp(argv[1],"drop"))
        run_client(!strcmp(argv[1],"drop"),dual,repeat);
    else stop("unknown role");
    return 0;
}
