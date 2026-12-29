/* 在一个进程中顺序调用三方接口。每轮为同一份凭据记录一次注册、一次登录。 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "fido.h"
#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <sodium.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "bench.c:%d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC_RAW, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static bool touch(void) { return true; }

static void measure(Device *d, Account *s, int rank, bool reg, int batch, int round) {
    bool dual = d->dual, first_ok = false;
    const char *pin = "123456";
    byte offer[POINT], k[32], confirm[32], bs_c[32], bs_t[32], tag[32], tb[32], feature[BIO_BYTES];
    PinRecord record;
    Pending pending;
    Reply reply;
    Session session;
    Client client = {0};
    Frame challenge, cmd, answer, response;
    uint64_t setup = 0, site = 0;
    memset(feature, reg ? 0 : 3, sizeof feature);

    /* 两条独立命令均初始化认证器。只有首次注册时才设置 PIN。 */
    uint64_t start = now();
    EVP_PKEY *boot = device_reboot();
    uint64_t reboot = now() - start;
    CHECK(boot != NULL);
    if (reg) {
        start = now();
        CHECK(setup_offer(boot, offer));
        CHECK(setup_client(offer, pin, &record));
        CHECK(setup_device(d, boot, &record));
        setup = now() - start;
    }
    EVP_PKEY_free(boot);

    start = now();
    CHECK(bind_start(&pending, pin));
    Request request = pending.request;   /* bind_finish 会清除 pending。 */
    CHECK(bind_device(d, &request, &reply, k));
    bind_finish(&pending, &reply, confirm, bs_c);
    CHECK(bind_confirm(k, &request, &reply, confirm, bs_t));
    uint64_t bind = now() - start;

    randombytes_buf(tb, sizeof tb);
    if (dual && reg) {
        start = now();
        CHECK(project_mlkem_1024_keypair(s->site_pk, s->site_sk) == 0);
        site = now() - start;
    }
    start = now();
    CHECK(server_challenge(s, reg, false, tb, &session, &challenge));
    uint64_t chall = now() - start;

    start = now();
    CHECK(client_command(&client, reg, dual, tb, &challenge, &cmd));
    auth(bs_c, &cmd, tag);
    uint64_t command = now() - start;

    start = now();
    CHECK(validate(bs_t, &cmd, tag, touch));
    CHECK(device_reply(d, reg, &cmd, NULL, &answer));
    uint64_t device = now() - start;

    start = now();
    CHECK(client_response(&client, reg, &answer, dual ? s->site_pk : NULL,
                          dual ? feature : NULL, &response));
    uint64_t assembly = now() - start;

    start = now();
    bool accepted = server_verify(s, reg, &session, &response, &first_ok);
    uint64_t verify = now() - start;
    CHECK(first_ok && accepted && s->alg.kem == rank && d->alg.kem == rank);
    CHECK(counter(d->count) == (reg ? 0u : 1u) && counter(s->count) == counter(d->count));
    sodium_memzero(&client, sizeof client);
    sodium_memzero(&session, sizeof session);

    if (!batch) return;   /* 预热仅核验结果。 */
    uint64_t total = reboot + setup + site + bind + chall + command + device + assembly + verify;
    size_t config = reg ? sizeof offer + sizeof record : 0;
    size_t binding = sizeof request + sizeof reply + sizeof confirm;
    size_t bytes = config + binding + sizeof tag + challenge.len + cmd.len + answer.len + response.len;
    printf("%s,%d,%d,%d,%s", dual ? "dual" : "single", rank * 256, batch, round,
           reg ? "register" : "login");
    uint64_t times[] = {reboot, setup, site, bind, chall, command, device, assembly, verify, total};
    for (size_t i = 0; i < sizeof times / sizeof *times; ++i) printf(",%" PRIu64, times[i]);
    printf(",%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu\n", config, binding, sizeof tag,
           challenge.len, cmd.len, answer.len, response.len, bytes);
}

static void cycle(int batch, int round, int offset) {
    for (int j = 0; j < 6; ++j) {
        int group = (offset + j) % 6, rank = 2 + group / 2;
        Device d = {.dual = group % 2};
        Account s = {.dual = d.dual};
        /* 仅测量程序把目标凭据参数调至首位。 */
        s.policy = (Offers){.pair = {{4,HMAC512_256}, {3,HMAC512_256}, {2,HMAC512_256}}};
        Algorithm first = s.policy.pair[0];
        s.policy.pair[0] = s.policy.pair[4 - rank];
        s.policy.pair[4 - rank] = first;
        measure(&d, &s, rank, true, batch, round);
        measure(&d, &s, rank, false, batch, round);
        sodium_memzero(&d, sizeof d);
        sodium_memzero(&s, sizeof s);
    }
}

int main(int argc, char **argv) {
    bool smoke = argc == 2 && !strcmp(argv[1], "--smoke");
    if (argc != 1 && !smoke) { fputs("usage: api-bench [--smoke]\n", stderr); return 2; }
    CHECK(sodium_init() >= 0);
    OQS_init();
    puts("mode,kem,batch,round,action,reboot_ns,setup_ns,site_ns,bind_ns,challenge_ns,"
         "command_ns,device_ns,response_ns,verify_ns,total_ns,setup_B,bind_B,tag_B,"
         "challenge_B,command_B,answer_B,response_B,total_B");
    /* 每轮改变六组的起始位置。正式测量前各组预热 20 轮。 */
    if (smoke) cycle(1, 1, 0);
    else {
        for (int i = 0; i < 20; ++i) cycle(0, i + 1, i);
        for (int i = 0; i < 500; ++i) cycle(1 + i / 100, 1 + i % 100, i);
    }
    OQS_destroy();
    CHECK(fflush(stdout) == 0 && !ferror(stdout));
    return 0;
}
