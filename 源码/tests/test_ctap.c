#include "ctap.h"
#include <assert.h>
#include <sodium.h>
#include <oqs/oqs.h>
#include <stdio.h>
static void exchange(Token *t,const char *pin,bool expected) {
    Client c={0};
    Reply b;
    byte tag[32],cmd[]={1,2,3};
    assert(bind_start(&c,pin,t->id));
    assert(bind_token(t,&c.state.request,&b));
    assert(bind_finish(&c,&b));
    assert(!bind_finish(&c,&b));
    assert(auth(&c,cmd,sizeof cmd,tag));
    assert(!auth(&c,cmd,sizeof cmd,tag));
    assert(validate(t,cmd,sizeof cmd,tag)==expected);
    assert(!validate(t,cmd,sizeof cmd,tag));
}
int main(void) {
    assert(sodium_init()>=0);
    OQS_init();
    Token t={.configured=true};
    assert(!pin_value(t.pw,"123") && !pin_value(t.pw,"你好啊"));
    assert(pin_value(t.pw,"你好世界"));
    exchange(&t,"你好世界",true);
    exchange(&t,"123456",false);
    exchange(&t,"你好世界",true);
    assert(!t.failures);
    destroy_token(&t);
    OQS_destroy();
    puts("TEMPO and single-command authorization passed");
}
