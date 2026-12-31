/*
 * make
 * D=$(mktemp -d)
 * ./build/fido-demo register dual "$D"
 * ./build/fido-demo login    dual "$D"   # 可反复执行
 *
 * 或在三个终端依次执行（把 "$D" 换成同一私有目录）：
 * ./build/fido-demo server "$D" dual
 * ./build/fido-demo device "$D" dual
 * ./build/fido-demo client "$D" dual  # 首次注册并登录，之后只登录
 * FIDO_UV=1 请求设备本地验证。FIDO_TOUCH=ask 在设备端等待回车确认。
 * 客户端可追加 --ask-pin 和（双因子）--feature FILE。无选项时使用演示输入。
 * FILE 为 64 字节二进制特征。新账户保存在 DIR/credentials。
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "roles_io.h"
#include "ctap.h"
#include <inttypes.h>
#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <sys/wait.h>
#include <termios.h>

enum { DONE=0, REGISTER=1, LOGIN=2 };
static bool ask_pin;
static const char *feature_path;
static int input_dir;
static struct termios normal;

static void cancel_pin(int sig) {
    tcsetattr(STDIN_FILENO,TCSAFLUSH,&normal);
    _exit(128+sig);
}

/* 终端关闭回显。脚本只读一行，避免读走设备端等待的触摸确认。 */
static bool input_pin(char pin[PIN_PAD+1], bool reg) {
    if (!ask_pin) {
        strcpy(pin,"123456");
        return true;
    }
    const int signals[]={SIGINT,SIGQUIT,SIGTERM,SIGHUP,SIGTSTP};
    bool tty=isatty(STDIN_FILENO);
    if (tty) {
        check(!tcgetattr(STDIN_FILENO,&normal),"read terminal settings");
        struct termios hidden=normal;
        hidden.c_lflag&=~(ECHO|ECHONL);
        for (size_t i=0;i<sizeof signals/sizeof *signals;i++) signal(signals[i],cancel_pin);
        check(!tcsetattr(STDIN_FILENO,TCSANOW,&hidden),"disable PIN echo");
        fputs(reg ? "Set PIN: " : "PIN: ",stderr);
    }
    size_t n=0;
    bool ok=true;
    for (;;) {
        char c;
        ssize_t r=read(STDIN_FILENO,&c,1);
        if (r<0 && errno==EINTR) continue;
        if (!r || (r==1 && c=='\n')) break;
        if (r<0 || !c || n==PIN_PAD) { ok=false; break; }
        pin[n++]=c;
    }
    if (tty) {
        check(!tcsetattr(STDIN_FILENO,TCSAFLUSH,&normal),"restore terminal settings");
        for (size_t i=0;i<sizeof signals/sizeof *signals;i++) signal(signals[i],SIG_DFL);
        fputc('\n',stderr);
    }
    if (n && pin[n-1]=='\r') n--;
    pin[n]=0;
    return ok && valid_pin(pin);
}

static void input_feature(byte feature[BIO_BYTES], bool reg) {
    if (feature_path) {
        read_exact_at(input_dir,feature_path,feature,BIO_BYTES,
                      "--feature requires a readable 64-byte binary file");
    } else {
        check(reg || (access("feature.required",F_OK)<0 && errno==ENOENT),
              "this account requires --feature FILE");
        memset(feature,reg ? 0 : 3,BIO_BYTES);  /* 默认样本的汉明距离为 128。 */
    }
}

static bool touch(void) {
    const char *mode=getenv("FIDO_TOUCH");
    if (mode && !strcmp(mode,"ask")) {
        puts("device: touch (Validate) - press Enter to confirm");
        return getchar()=='\n';
    }
    puts("device: touch (Validate)");
    return true;
}
static bool verify_user(void) { puts("device: UV (simulated)"); return true; }

/* 认证器进程启动时执行 Reboot。仅首次注册时执行 Setup，登录时恢复设备记录。 */
static void device(Peer fd, bool dual) {
    Device d={.dual=dual};
    EVP_PKEY *boot=device_reboot();
    check(boot!=NULL,"P-384 reboot");
    for (;;) {
        byte action;
        read_all(fd.in,&action,1);
        if (action==DONE) break;
        check(action==REGISTER || action==LOGIN,"unknown operation");
        bool reg=action==REGISTER;
        if (!d.alg.kem) enter_store(reg);
        if (reg) {
            byte offer[POINT];
            PinRecord record;
            check(boot && !d.alg.kem && setup_offer(boot,offer),"setup offer");
            send_all(fd.out,offer,sizeof offer);
            read_all(fd.in,&record,sizeof record);
            check(setup_device(&d,boot,&record),"setup record");
        } else if (!d.alg.kem) {
            load_device(&d);
            check(d.dual==dual,"device mode");
        }
        EVP_PKEY_free(boot);
        boot=NULL;

        Request request;
        Reply reply;
        byte k[32], confirm[32], bs[32], tag[32];
        read_all(fd.in,&request,sizeof request);
        check(bind_device(&d,&request,&reply,k),"Bind reply");
        send_all(fd.out,&reply,sizeof reply);
        read_all(fd.in,confirm,sizeof confirm);
        check(bind_confirm(k,&request,&reply,confirm,bs),"Bind confirmation failed (check PIN)");

        Frame cmd, answer;
        read_frame(fd.in,&cmd);
        read_all(fd.in,tag,32);
        check(validate(bs,&cmd,tag,touch),"Validate");
        check(device_reply(&d,reg,&cmd,verify_user,&answer),"credential response");
        snapshot("device",&d,sizeof d,reg?CREATE:UPDATE);
        printf("device counter=%" PRIu64 "\n",counter(d.count));
        send_frame(fd.out,&answer);
    }
    EVP_PKEY_free(boot);
    sodium_memzero(&d,sizeof d);
}

/* 注册时按 ML-KEM-1024、768、512 的顺序提供算法对，登录沿用已登记的算法。 */
static void server(Peer fd, bool dual, const byte tb[32]) {
    Account s={.dual=dual};
    bool uv=getenv("FIDO_UV") && !strcmp(getenv("FIDO_UV"),"1");
    for (;;) {
        byte action;
        read_all(fd.in,&action,1);
        if (action==DONE) break;
        check(action==REGISTER || action==LOGIN,"unknown operation");
        bool reg=action==REGISTER;
        if (!s.alg.kem) enter_store(reg);
        if (reg) {
            s.policy=(Offers){.pair={{4,HMAC512_256},{3,HMAC512_256},{2,HMAC512_256}}};
            if (dual) {
                check(!project_mlkem_1024_keypair(s.site_pk,s.site_sk),"site key");
                write_file("site.pub",s.site_pk,sizeof s.site_pk);
            }
        } else if (!s.alg.kem) {
            snapshot("account",&s,sizeof s,LOAD);
            check(s.dual==dual,"account mode");
        }
        Session session;
        Frame challenge,response;
        check(server_challenge(&s,reg,uv,tb,&session,&challenge),"challenge");
        send_frame(fd.out,&challenge);
        read_frame(fd.in,&response);
        bool first_ok;
        byte accepted=server_verify(&s,reg,&session,&response,&first_ok);
        sodium_memzero(&session,sizeof session);
        if (reg ? accepted : first_ok) snapshot("account",&s,sizeof s,reg?CREATE:UPDATE);
        printf("server counter=%" PRIu64 " ML-KEM-%u accepted=%u\n",
               counter(s.count),256u*s.alg.kem,accepted);
        send_all(fd.out,&accepted,1);
    }
    sodium_memzero(&s,sizeof s);
}

/* 发出绑定确认符后，客户端请求注册参数或登录挑战，再为命令计算认证标签。 */
static bool client_round(Peer token, Peer service, bool dual, byte action, const byte tb[32]) {
    bool reg=action==REGISTER;
    byte bs[32], tag[32], feature[BIO_BYTES];
    char pin[PIN_PAD+1]={0};
    if (dual) input_feature(feature,reg);
    if (!input_pin(pin,reg)) {
        sodium_memzero(pin,sizeof pin);
        check(false,"PIN must contain at least 4 characters and at most 63 UTF-8 bytes");
    }
    send_all(token.out,&action,1);
    if (reg) {
        byte offer[POINT];
        PinRecord record;
        read_all(token.in,offer,sizeof offer);
        check(setup_client(offer,pin,&record),"PIN setup");
        send_all(token.out,&record,sizeof record);
    }

    Pending pending;
    Reply reply;
    check(bind_start(&pending,pin),"Bind start");
    sodium_memzero(pin,sizeof pin);
    send_all(token.out,&pending.request,sizeof pending.request);
    read_all(token.in,&reply,sizeof reply);
    byte confirm[32];
    bind_finish(&pending,&reply,confirm,bs);
    send_all(token.out,confirm,sizeof confirm);

    Client c={0};
    Frame challenge,cmd,answer,response;
    send_all(service.out,&action,1);
    read_frame(service.in,&challenge);
    check(client_command(&c,reg,dual,tb,&challenge,&cmd),"client command");
    auth(bs,&cmd,tag);
    send_frame(token.out,&cmd);
    send_all(token.out,tag,32);
    read_frame(token.in,&answer);

    byte site_pk[MAX_PK];
    if (dual) read_file(reg ? PENDING_DIR "/site.pub" : "site.pub",site_pk,sizeof site_pk);
    bool ok=client_response(&c,reg,&answer,dual?site_pk:NULL,dual?feature:NULL,&response);
    sodium_memzero(feature,sizeof feature);
    sodium_memzero(&c,sizeof c);
    check(ok,"client response");
    send_frame(service.out,&response);
    byte result;
    read_all(service.in,&result,1);
    if (result!=1) return false;
    if (reg) {
        /* 只记输入方式。使用文件注册后，登录必须提供本轮样本。 */
        if (feature_path) write_file(PENDING_DIR "/feature.required","",0);
        check(!rename(PENDING_DIR,RECORD_DIR),"commit registration");
    }
    puts(reg?"register OK":"login OK");
    return true;
}

static bool client(Peer token, Peer service, bool dual, const char *action, const byte tb[32]) {
    bool accepted=true;
    bool fresh=access(RECORD_DIR,F_OK) && access("device.state",F_OK) && access("account.state",F_OK);
    if (!strcmp(action,"register") || (!strcmp(action,"auto") && fresh)) {
        check(fresh,"already registered, use login");
        discard_registration();
        check(!mkdir(PENDING_DIR,0700) && !atexit(discard_registration),"stage registration");
        accepted=client_round(token,service,dual,REGISTER,tb);
    }
    if (accepted && strcmp(action,"register")) {
        enter_store(false);
        check(!access("device.state",F_OK) && !access("account.state",F_OK),"register first");
        accepted=client_round(token,service,dual,LOGIN,tb);
    }
    /* 服务器拒绝请求时，另两端也需要收到结束通知。 */
    byte end=DONE;
    send_all(token.out,&end,1);
    send_all(service.out,&end,1);
    return accepted;
}

/* 一个终端时由客户端启动另外两个进程。三个终端运行使用相同的角色函数。 */
static bool launch(bool dual, const char *action) {
    shared_terminal=true;
    int t[2], s[2];
    check(!socketpair(AF_UNIX,SOCK_STREAM,0,t) && !socketpair(AF_UNIX,SOCK_STREAM,0,s),
          "socketpair");
    pid_t dev=fork();
    check(dev>=0,"fork device");
    if (!dev) {
        close(t[0]); close(s[0]); close(s[1]);
        device((Peer){t[1],t[1]},dual);
        _exit(0);
    }
    close(t[1]);
    /* 启动程序为这条连接提供共享输入，只有客户端和服务器需要 tb。 */
    byte tb[32];
    randombytes_buf(tb,sizeof tb);
    pid_t srv=fork();
    check(srv>=0,"fork server");
    if (!srv) {
        close(s[0]); close(t[0]);
        server((Peer){s[1],s[1]},dual,tb);
        _exit(0);
    }
    close(s[1]);
    bool accepted=client((Peer){t[0],t[0]},(Peer){s[0],s[0]},dual,action,tb);
    close(t[0]); close(s[0]);
    int status;
    check(waitpid(dev,&status,0)==dev && status==0,"device process");
    check(waitpid(srv,&status,0)==srv && status==0,"server process");
    return accepted;
}

int main(int argc, char **argv) {
    int end=1;
    while (end<argc && strncmp(argv[end],"--",2)) end++;
    if (end<3 || end>5) {
        bool help=argc==2 && !strcmp(argv[1],"--help");
        fputs("usage: fido-demo register|login single|dual DIR [options]\n"
              "       fido-demo server|device DIR [single|dual]\n"
              "       fido-demo client DIR [single|dual [register|login]] [options]\n"
              "  --ask-pin       prompt without echo or read one line from stdin\n"
              "  --feature FILE  read 64 raw bytes (dual only)\n",help?stdout:stderr);
        return help?0:2;
    }
    const char *role=argv[1];
    bool automatic=!strcmp(role,"register") || !strcmp(role,"login");
    check(!automatic || end==4,"expected register|login single|dual DIR");
    if (!strcmp(role,"server") || !strcmp(role,"device"))
        check(end<=4,"expected server|device DIR [single|dual]");
    const char *dir=automatic?argv[3]:argv[2];
    const char *mode=automatic?argv[2]:end>=4?argv[3]:"single";
    const char *action=automatic?role:end==5?argv[4]:"auto";
    bool dual=!strcmp(mode,"dual");
    check(dual || !strcmp(mode,"single"),"expected single or dual");
    check(end<5 || !strcmp(action,"register") || !strcmp(action,"login"),
          "expected register or login");
    for (int i=end;i<argc;i++) {
        check(automatic || !strcmp(role,"client"),"input options belong to the client");
        if (!strcmp(argv[i],"--ask-pin") && !ask_pin) ask_pin=true;
        else if (!strcmp(argv[i],"--feature") && !feature_path) {
            check(dual && i+1<argc && strncmp(argv[i+1],"--",2),"expected dual mode and --feature FILE");
            feature_path=argv[++i];
            input_dir=open(".",O_RDONLY|O_DIRECTORY); /* 相对路径以启动目录为准。 */
            check(input_dir>=0,"open input directory");
        } else check(false,"unknown or duplicate option (see --help)");
    }
    setvbuf(stdout,NULL,_IOLBF,0);
    signal(SIGPIPE,SIG_IGN);
    umask(0077);
    struct stat st;
    check(!chdir(dir) && !stat(".",&st) && st.st_uid==getuid() && !(st.st_mode&0077),
          "use a private directory, e.g. mktemp -d");
    /* 只允许一个客户端使用该目录，进程退出即释放锁。 */
    if (automatic || !strcmp(role,"client")) {
        client_root=open(".",O_RDONLY|O_DIRECTORY);
        check(client_root>=0 && !flock(client_root,LOCK_EX|LOCK_NB),"directory busy");
    }
    check(sodium_init()>=0,"libsodium");
    OQS_init();
    bool accepted=true;
    if (automatic) accepted=launch(dual,action);
    else if (!strcmp(role,"device")) device(endpoint("device",true,NULL),dual);
    else if (!strcmp(role,"server") || !strcmp(role,"client")) {
        /* 分终端时，由启动层在建立管道时给两端提供同一份 tb。 */
        bool owner=!strcmp(role,"server");
        byte tb[32];
        if (owner) randombytes_buf(tb,sizeof tb);
        Peer service=endpoint("server",owner,tb);
        if (owner) server(service,dual,tb);
        else accepted=client(endpoint("device",false,NULL),service,dual,action,tb);
    } else check(false,"unknown role");
    if (feature_path) close(input_dir);
    OQS_destroy();
    check(accepted,"server rejected");
    return 0;
}
