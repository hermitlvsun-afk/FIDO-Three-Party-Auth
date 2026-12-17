#include "ctap.h"
#include <assert.h>
#include <stdio.h>
#include <sodium.h>

static const byte message[] = "getAssertion";
static void authorize(Token *t, const char *pin, byte tag[32]) {
    Client c = {0};
    byte reply[32];
    assert(bind_start(&c, pin, t->public_key));
    assert(bind_token(t, &c.request, reply));
    assert(bind_finish(&c, reply));
    assert(auth(&c, message, sizeof message-1, tag));
    assert(!auth(&c, message, sizeof message-1, tag));
}

int main(void) {
    assert(sodium_init() >= 0);
    Token t = {0};
    Setup m;
    byte tag[32];
    assert(token_reboot(&t));
    assert(!setup_request(t.public_key, "123", &m));
    assert(setup_request(t.public_key, "123456", &m));
    m.tag[0] ^= 1;
    assert(!setup(&t, &m));
    m.tag[0] ^= 1;
    assert(setup(&t, &m));
    assert(!setup(&t, &m));
    authorize(&t, "123456", tag);
    assert(validate(&t, message, sizeof message-1, tag));
    assert(!validate(&t, message, sizeof message-1, tag));
    authorize(&t, "123457", tag);
    assert(!validate(&t, message, sizeof message-1, tag));
    authorize(&t, "123456", tag);
    assert(!validate(&t, message, 3, tag));
    authorize(&t, "123456", tag);
    assert(token_reboot(&t));
    assert(!validate(&t, message, sizeof message-1, tag));
    Request invalid = {0};
    assert(!bind_token(&t, &invalid, tag));
    authorize(&t, "123456", tag);
    assert(validate(&t, message, sizeof message-1, tag));
    destroy_token(&t);
    puts("CTAP setup, CPace bind, auth, validate, rejection and reboot passed");
}
