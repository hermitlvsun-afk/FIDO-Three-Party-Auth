#include <string.h>
#include "fido.h"
#include <assert.h>
#include <stdio.h>
#include <sodium.h>
#include <oqs/oqs.h>
#include <time.h>

static const char rp[] = "example.org", pin[] = "123456";

static void trial(bool dual, int index) {
    Device d = {0};
    Server s;
    Timings reg, login;
    byte tb[32], sample[BIO] = {0};
    byte *feature = dual ? sample : NULL;
    assert(init_server(&s, rp, dual, 150));
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    assert(provision(&d, pin));
    uint64_t setup_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
    randombytes_buf(tb, 32);
    if (index == -1) {
        assert(!transact(&s,&d,rp,"999999",tb,true,feature,NULL));
        assert(!s.registered && !d.device.registered);
    }
    assert(transact(&s,&d,rp,pin,tb,true,feature,&reg));
    randombytes_buf(tb, 32);
    if (index == -1) {
        assert(!transact(&s,&d,rp,"999999",tb,false,feature,NULL));
        assert(!transact(&s,&d,"wrong.org",pin,tb,false,feature,NULL));
        if (dual) {
            assert(!transact(&s,&d,rp,pin,tb,false,NULL,NULL));
            memset(sample, 255, BIO);
            assert(!transact(&s,&d,rp,pin,tb,false,sample,NULL));
            memset(sample, 0, BIO);
        }
        assert(s.count == 0 && d.device.count == 0);
    }
    assert(transact(&s,&d,rp,pin,tb,false,feature,&login));
    assert(s.count == 1 && d.device.count == 1 && !d.authorization.bound);
    if (index >= 0) {
        printf("%d,%d,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n", index, dual,
               setup_ns, reg.challenge, reg.bind, reg.response, reg.verify,
               login.challenge, login.bind, login.response, login.verify,
               reg.token, reg.server, login.token, login.server);
    }
    destroy_token(&d.authorization);
    sodium_memzero(&d, sizeof d);
    sodium_memzero(&s, sizeof s);
}

int main(void) {
    assert(sodium_init() >= 0);
    OQS_init();
    puts("trial,dual,setup_ns,reg_begin,reg_bind,reg_response,reg_verify,auth_begin,auth_bind,auth_response,auth_verify,reg_T,reg_S,auth_T,auth_S");
    for (int i = -30; i < 1000; i++) {
        trial(i % 2 == 0, i);
        trial(i % 2 != 0, i);
    }
    OQS_destroy();
}
