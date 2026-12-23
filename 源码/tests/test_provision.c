#include "fido.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
typedef struct {
    MessageKind stop;
    unsigned seen[MESSAGE_COUNT],touches;
    size_t bytes;
} Trace;
static bool touch(void *ctx,const char *purpose,bool enroll) {
    Trace *log=ctx;
    assert(enroll && !strcmp(purpose,FIDO_SETUP_CONTEXT));
    log->touches++;
    return true;
}
static size_t relay(void *ctx,MessageKind kind,const uint8_t *a,uint8_t *b,size_t n) {
    Trace *log=ctx;
    static const size_t sizes[]={1216,1088,32,80,32};
    assert(kind>=PIN_OFFER && kind<MESSAGE_COUNT && n==sizes[kind-PIN_OFFER]);
    log->seen[kind]++;
    log->bytes+=n;
    memcpy(b,a,n);
    if(log->stop==kind) return 0;
    return n;
}

static void split_setup(bool deliver_receipt) {
    uint8_t fp[32];
    Trace log={0};
    Device *d=device_issue(touch,&log,fp);
    SetupClient *c=NULL;
    SetupDevice *t=NULL;
    FidoFrame x,y;
    assert(d);
    /* Cancelling before either side has sent a record allows a fresh start. */
    assert(setup_device_start(d,&t,&x)==FIDO_OK && x.len==1216);
    assert(setup_client_start(fp,"123456",&c)==FIDO_OK);
    assert(setup_device_confirm(t)==FIDO_STATE);
    assert(provision(d,fp,"123456")==FIDO_STATE);
    assert(setup_client_finish(c,NULL)==FIDO_DENIED);
    assert(setup_device_finish(t)==FIDO_DENIED && !log.touches);

    assert(setup_client_start(fp,"你好世界",&c)==FIDO_OK);
    assert(setup_device_start(d,&t,&x)==FIDO_OK && x.len==1216);
    assert(setup_client_step(c,&x,&y)==FIDO_OK && y.len==1088);
    assert(setup_device_step(t,&y,&x)==FIDO_OK && x.len==32);
    assert(setup_client_step(c,&x,&y)==FIDO_OK && y.len==80);
    assert(setup_device_step(t,&y,&x)==FIDO_STATE && !log.touches);
    assert(setup_device_confirm(t)==FIDO_OK && log.touches==1);
    assert(setup_device_confirm(t)==FIDO_STATE && log.touches==1);
    assert(setup_device_step(t,&y,&x)==FIDO_OK && x.len==32);
    assert(setup_device_finish(t)==FIDO_OK);
    assert(setup_client_finish(c,deliver_receipt?&x:NULL)==
           (deliver_receipt?FIDO_OK:FIDO_UNCONFIRMED));
    assert(provision(d,fp,"123456")==FIDO_STATE);
    device_free(d);
}
int main(void) {
    assert(fido_init()==FIDO_OK);
    split_setup(true);
    split_setup(false);
    uint8_t fp[32],other[32];
    Trace log={0};
    Device *d=device_issue(touch,&log,fp);
    Device *second=device_issue(touch,&log,other);
    assert(d && second && device_transport(d,relay,&log)==FIDO_OK);
    assert(provision(d,other,"123456")==FIDO_DENIED);
    assert(!log.seen[PIN_RECORD] && !log.touches);
    assert(provision(d,fp,"123")==FIDO_ARGUMENT);
    for(MessageKind k=PIN_OFFER;k<=PIN_RECORD;k++) {
        log=(Trace){.stop=k};
        assert(provision(d,fp,"123456")==FIDO_DENIED);
        if(k<PIN_RECORD) assert(!log.seen[PIN_RECORD]);
    }
    log=(Trace){0};
    assert(provision(d,fp,"你好世界")==FIDO_OK);
    assert(log.bytes==2448 && log.touches==1);
    assert(provision(d,fp,"123456")==FIDO_STATE);
    log=(Trace){.stop=PIN_RECEIPT};
    assert(device_transport(second,relay,&log)==FIDO_OK);
    assert(provision(second,other,"123456")==FIDO_UNCONFIRMED);
    assert(provision(second,other,"123456")==FIDO_STATE);
    device_free(d);
    device_free(second);
    puts("Authenticated ML-KEM PIN setup and receipt handling passed");
}
