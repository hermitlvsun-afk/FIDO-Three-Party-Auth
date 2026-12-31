/* 只用于同机示例。每个私有目录模拟一个已认证的本地环境。 */
#pragma once
#include "fido.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>

/* 每个角色独占一个进程，出错时终止本次演示。 */
static bool shared_terminal;
static void check(bool ok, const char *what) {
    if (!ok) { fprintf(stderr,"fido-demo: %s\n",what); exit(1); }
}

static void send_all(int fd, const void *p, size_t n) {
    const byte *src=p;
    while (n) {
        ssize_t k=write(fd,src,n);
        if (k<0 && errno==EINTR) continue;
        check(k>0,"write failed");
        src+=k;
        n-=(size_t)k;
    }
}
static void read_all(int fd, void *p, size_t n) {
    byte *dst=p;
    while (n) {
        ssize_t k=read(fd,dst,n);
        if (k<0 && errno==EINTR) continue;
        /* 同一终端已输出导致对端退出的错误，避免另外两端重复报断开。 */
        if (!k && shared_terminal) exit(1);
        check(k>0,"read failed or peer disconnected");
        dst+=k;
        n-=(size_t)k;
    }
}

/* 用长度前缀分隔变长消息。 */
static void send_frame(int fd, const Frame *f) {
    byte len[2]={(byte)(f->len>>8),(byte)f->len};
    send_all(fd,len,2);
    send_all(fd,f->data,f->len);
}
static void read_frame(int fd, Frame *f) {
    byte len[2];
    read_all(fd,len,2);
    f->len=len[0]*256u+len[1];
    check(f->len<=sizeof f->data,"oversize frame");
    read_all(fd,f->data,f->len);
}

static void write_file(const char *name, const void *data, size_t n) {
    int fd=open(name,O_CREAT|O_EXCL|O_WRONLY,0600);
    check(fd>=0,"new record requires a fresh directory");
    send_all(fd,data,n);
    check(!close(fd),"save file");
}
static void read_exact_at(int dir, const char *name, void *data, size_t n, const char *error) {
    struct stat st;
    int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    check(fd>=0 && !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size==(off_t)n,error);
    read_all(fd,data,n);
    close(fd);
}
static void read_file(const char *name, void *data, size_t n) {
    read_exact_at(AT_FDCWD,name,data,n,"missing or incompatible record");
}

/* 分终端使用两条单向管道，单终端使用双向套接字。 */
typedef struct { int in, out; } Peer;
static char req[32], rep[32], waiting[32], tb_path[48];
static void clear_waiting(void) {
    unlink(req);
    unlink(rep);
    if (tb_path[0]) unlink(tb_path);
    rmdir(waiting);
}
static void stop_waiting(int sig) {
    clear_waiting();
    _exit(128+sig);
}
/* 强制退出后只复用本用户遗留的管道，普通文件和符号链接一律拒绝。 */
static bool prepare_pipe(const char *path) {
    struct stat st;
    if (!mkfifo(path,0600)) return true;
    return errno==EEXIST && !lstat(path,&st) && S_ISFIFO(st.st_mode) &&
           st.st_uid==getuid() && !(st.st_mode&0077);
}
static Peer endpoint(const char *name, bool owner, byte *tb) {
    snprintf(req,sizeof req,"%s.in",name);
    snprintf(rep,sizeof rep,"%s.out",name);
    snprintf(waiting,sizeof waiting,".roles-%s-wait",name);
    if (tb) snprintf(tb_path,sizeof tb_path,"%s/tb",waiting);
    else tb_path[0]='\0';
    Peer p;
    if (owner) {
        /* 同一角色只有一个进程能接管上次中断留下的管道。 */
        check(!mkdir(waiting,0700) || errno==EEXIST,"create wait directory");
        int lock=open(waiting,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
        check(lock>=0 && !flock(lock,LOCK_EX|LOCK_NB),"role already waiting");
        bool input=prepare_pipe(req);
        if (!input || !prepare_pipe(rep)) {
            if (input) unlink(req);
            rmdir(waiting);
            check(false,"create pipes");
        }
        signal(SIGINT,stop_waiting);
        signal(SIGTERM,stop_waiting);
        signal(SIGHUP,stop_waiting);
        if (tb) {
            unlinkat(lock,"tb",0);  /* 丢弃上次中断遗留的输入。 */
            write_file(tb_path,tb,32);
        }
        printf("%s ready\n",name);
        p.in=open(req,O_RDONLY|O_NOFOLLOW);
        p.out=p.in<0 ? -1 : open(rep,O_WRONLY|O_NOFOLLOW);
        signal(SIGINT,SIG_DFL);
        signal(SIGTERM,SIG_DFL);
        signal(SIGHUP,SIG_DFL);
        clear_waiting();
        close(lock);
    } else {
        /* 先读共享输入。管道接通后，等待端便可清理临时文件。 */
        if (tb) read_exact_at(AT_FDCWD,tb_path,tb,32,"start device and server first");
        p.out=open(req,O_WRONLY|O_NOFOLLOW);
        check(p.out>=0,"start device and server first");
        p.in=open(rep,O_RDONLY|O_NOFOLLOW);
    }
    check(p.in>=0 && p.out>=0,"open pipes");
    return p;
}

/* 新注册在独立目录中完成。旧版账户仍直接从原目录读取。 */
#define PENDING_DIR ".roles-register"
#define RECORD_DIR "credentials"
static int client_root;
static void enter_store(bool reg) {
    int fd=open(reg?PENDING_DIR:RECORD_DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (fd<0 && !reg && errno==ENOENT) return;
    check(fd>=0 && !fchdir(fd),"open credential directory");
    close(fd);
}

/* 仅客户端清理未提交的注册，始终保留已经生效的记录。 */
static void discard_registration(void) {
    int fd=openat(client_root,PENDING_DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (fd<0) return;
    const char *files[]={"device.key","device.state","account.key","account.state","site.pub","feature.required"};
    for (size_t i=0;i<sizeof files/sizeof *files;i++) unlinkat(fd,files[i],0);
    close(fd);
    unlinkat(client_root,PENDING_DIR,AT_REMOVEDIR);
}

/* 示例把各自的存储密钥与密文放在同一私有目录。只保存长期记录。 */
enum StoreMode { LOAD, CREATE, UPDATE };
static void snapshot(const char *role, void *record, size_t n, enum StoreMode mode) {
    char path[40], keyfile[40], tmp[]=".new-XXXXXX";
    snprintf(path,sizeof path,"%s.state",role);
    snprintf(keyfile,sizeof keyfile,"%s.key",role);
    byte key[crypto_secretbox_KEYBYTES];
    size_t size=crypto_secretbox_NONCEBYTES+crypto_secretbox_MACBYTES+n;
    byte *buf=malloc(size);
    check(buf!=NULL,"snapshot allocation");
    byte *cipher=buf+crypto_secretbox_NONCEBYTES;
    if (mode==CREATE) {
        randombytes_buf(key,sizeof key);
        write_file(keyfile,key,sizeof key);
    } else read_file(keyfile,key,sizeof key);
    if (mode!=LOAD) {
        randombytes_buf(buf,crypto_secretbox_NONCEBYTES);
        check(!crypto_secretbox_easy(cipher,record,n,buf,key),"encrypt record");
        if (mode==CREATE) write_file(path,buf,size);
        else {
            int fd=mkstemp(tmp);
            check(fd>=0,"temporary record");
            send_all(fd,buf,size);
            check(!close(fd) && !rename(tmp,path),"save record");
        }
    } else {
        read_file(path,buf,size);
        check(!crypto_secretbox_open_easy(record,cipher,size-crypto_secretbox_NONCEBYTES,buf,key),
              "load record");
    }
    sodium_memzero(key,sizeof key);
    free(buf);
}

/* 旧快照在 PIN 哈希值之后多 32 字节。先按原格式验证并解密，再拷贝仍使用的字段。 */
static void load_device(Device *d) {
    struct stat st;
    byte old[sizeof *d+32];
    if (!stat("device.state",&st) &&
        st.st_size==(off_t)(sizeof old+crypto_secretbox_NONCEBYTES+crypto_secretbox_MACBYTES)) {
        snapshot("device",old,sizeof old,LOAD);
        size_t cut=offsetof(Device,rp);
        memcpy(d,old,cut);
        memcpy((byte *)d+cut,old+cut+32,sizeof *d-cut);
        sodium_memzero(old,sizeof old);
    } else snapshot("device",d,sizeof *d,LOAD);
}
