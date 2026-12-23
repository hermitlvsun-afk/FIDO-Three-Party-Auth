/*
 * ./build/demo-roles_app register single "$D"  # fresh private directory
 * ./build/demo-roles_app login    single "$D"  # new processes, saved state
 * For dual mode, use a separate directory and replace single with dual.
 *
 * The three roles have separate address spaces. PIN, presence, fingerprint
 * inventory, biometric features and connection binding are demonstration inputs.
 * Messages use private local socket pairs. Each process owns its library objects.
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "fido.h"
#include "roles_store.h"
#include <inttypes.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>

static const char rp[] = "example.org";

/* Local transport only. The header is never passed to the library. */
enum Message {
    ISSUED = 1, OFFER, KEM, PROOF, TOUCH, TOUCHED, RECORD, RECEIPT,
    START, READY, OPEN, CHALLENGE_MSG, BIND_REQ, BIND_REP, COMMAND,
    TOKEN_REPLY, RESPONSE_MSG, RESULT, CANCEL
};

static bool send_msg(int fd, enum Message kind, const FidoFrame *f) {
    size_t n = f ? f->len : 0;
    if (n > sizeof f->data) return false;
    uint8_t header[3] = {(uint8_t)kind, (uint8_t)(n >> 8), (uint8_t)n};
    return write_all(fd, header, 3) && (!n || write_all(fd, f->data, n));
}

static bool receive(int fd, enum Message expected, FidoFrame *f) {
    uint8_t header[3];
    if (!read_all(fd, header, 3) || header[0] != expected) return false;
    size_t n = (size_t)header[1] * 256 + header[2];
    if (!f) return n == 0;
    if (!n || n > sizeof f->data || !read_all(fd, f->data, n)) return false;
    f->len = n;
    return true;
}

/* One device slot and one independent server account. */
static bool persist_device(Device *d, Store *store) {
    size_t n = device_records_size(d);
    uint8_t *buf = malloc(n);
    bool ok = buf && device_save(d, store->key, store->version + 1, buf, n) == FIDO_OK &&
              commit(store, buf, n);
    free(buf);
    return ok;
}

static bool persist_account(Server *s, Store *store) {
    size_t n = server_blob_size();
    uint8_t *buf = malloc(n);
    bool ok = buf && server_save(s, store->key, store->version + 1, buf, n) == FIDO_OK &&
              commit(store, buf, n);
    free(buf);
    return ok;
}

static bool load_device(Device *d, Store *store) {
    size_t n = device_blob_size();
    uint8_t *file = read_snapshot(store, n);
    bool ok = file && device_load(d, store->key, store->version, file + 8, n) == FIDO_OK;
    free(file);
    return ok;
}

static bool load_account(Server *s, Store *store) {
    size_t n = server_blob_size();
    uint8_t *file = read_snapshot(store, n);
    bool ok = file && server_load(s, store->key, store->version, file + 8, n) == FIDO_OK;
    free(file);
    return ok;
}

/* Authenticator. Save the initial configuration before sending the receipt. */
static bool simulated_presence(void *ctx, const char *site, bool enroll) {
    (void)ctx;
    (void)enroll;
    return !strcmp(site, FIDO_SETUP_CONTEXT) || !strcmp(site, rp);
}

static bool setup_device(Device *d, int fd, Store *store) {
    SetupDevice *op = NULL;
    FidoFrame in, out;
    if (setup_device_start(d, &op, &out) != FIDO_OK) return false;
    bool done = send_msg(fd, OFFER, &out) &&
                receive(fd, KEM, &in) && setup_device_step(op, &in, &out) == FIDO_OK &&
                send_msg(fd, PROOF, &out) && receive(fd, TOUCH, NULL) &&
                setup_device_confirm(op) == FIDO_OK && send_msg(fd, TOUCHED, NULL) &&
                receive(fd, RECORD, &in) && setup_device_step(op, &in, &out) == FIDO_OK;
    FidoStatus status = setup_device_finish(op);
    return done && status == FIDO_OK && persist_device(d, store) && send_msg(fd, RECEIPT, &out);
}

static bool device_request(Device *d, int fd, Store *store, bool enroll) {
    DeviceOp *op = NULL;
    FidoFrame in, out;
    if (!receive(fd, START, NULL) || device_start(d, rp, enroll, &op) != FIDO_OK)
        return false;
    bool done = send_msg(fd, READY, NULL) &&
                receive(fd, BIND_REQ, &in) && device_step(op, &in, &out) == FIDO_OK &&
                send_msg(fd, BIND_REP, &out) &&
                receive(fd, COMMAND, &in) && device_step(op, &in, &out) == FIDO_OK;
    bool changed = false;
    FidoStatus status = device_finish_ex(op, &changed);
    /* Interrupted operations can also change the authorization attempt count. */
    if (changed && !persist_device(d, store)) {
        fputs("device storage failed\n", stderr);
        return false;
    }
    return done && status == FIDO_OK && send_msg(fd, TOKEN_REPLY, &out);
}

static bool run_device(int fd, bool enroll) {
    Store store = {.path = "device.state"};
    uint8_t fp[32];
    if (fido_init() != FIDO_OK || !open_key(&store, "device.key", enroll)) return false;
    Device *d = enroll ? device_issue(simulated_presence, NULL, fp)
                       : device_new(simulated_presence, NULL);
    if (!d) return false;
    bool ready = enroll ? create_file("device.fp", fp, 32) &&
                          send_msg(fd, ISSUED, NULL) && setup_device(d, fd, &store)
                        : load_device(d, &store);
    bool ok = ready && device_request(d, fd, &store, enroll);
    FidoRecordInfo info;
    if (ok && device_record_info(d, 0, &info) == FIDO_OK)
        printf("device counter=%" PRIu64 " version=%" PRIu64 "\n", info.counter, store.version);
    device_free(d);
    return ok;
}

/* Server. Finish every session once, including cancellation on disconnect. */
static bool server_request(Server *s, int fd, Store *store, bool enroll, const uint8_t tb[32]) {
    ServerOp *op = NULL;
    FidoFrame challenge, response;
    if (!receive(fd, OPEN, NULL) || server_start(s, tb, enroll, &op, &challenge) != FIDO_OK)
        return false;
    bool arrived = send_msg(fd, CHALLENGE_MSG, &challenge) &&
                   receive(fd, RESPONSE_MSG, &response);
    FidoStatus decision = server_finish(op, arrived ? &response : NULL);
    if (!arrived) return false;
    bool accepted = decision == FIDO_OK;
    if (accepted && !persist_account(s, store)) {
        fputs("account storage failed after acceptance\n", stderr);
        return false;
    }
    FidoFrame result = {.len = 1, .data = {accepted}};
    return send_msg(fd, RESULT, &result) && accepted;
}

static bool run_server(int fd, bool enroll, bool dual, const uint8_t tb[32]) {
    Store store = {.path = "account.state"};
    if (fido_init() != FIDO_OK || !open_key(&store, "account.key", enroll)) return false;
    Server *s = server_new(rp, dual, dual ? 150 : 0);
    if (!s) return false;
    bool ready = enroll || load_account(s, &store);
    bool ok = ready && server_request(s, fd, &store, enroll, tb);
    FidoRecordInfo info;
    if (ok && server_record_info(s, &info) == FIDO_OK)
        printf("server counter=%" PRIu64 " version=%" PRIu64 "\n", info.counter, store.version);
    server_free(s);
    return ok;
}

/* Client. The independent device.fp file models an authenticated inventory. */
static bool setup_client(int fd, const uint8_t fp[32], const char *pin) {
    SetupClient *op = NULL;
    FidoFrame in, out;
    if (setup_client_start(fp, pin, &op) != FIDO_OK) return false;
    bool done = receive(fd, OFFER, &in) && setup_client_step(op, &in, &out) == FIDO_OK &&
                send_msg(fd, KEM, &out) &&
                receive(fd, PROOF, &in) && setup_client_step(op, &in, &out) == FIDO_OK &&
                send_msg(fd, TOUCH, NULL) && receive(fd, TOUCHED, NULL) &&
                send_msg(fd, RECORD, &out) && receive(fd, RECEIPT, &in);
    FidoStatus status = setup_client_finish(op, done ? &in : NULL);
    if (status == FIDO_UNCONFIRMED) fputs("device setup unconfirmed\n", stderr);
    return status == FIDO_OK;
}

typedef struct { int fd; unsigned turn; const char *error; } Link;

static FidoStatus exchange(void *ctx, const FidoFrame *in, FidoFrame *out) {
    Link *link = ctx;
    unsigned turn = link->turn++;
    if (turn > 1) return FIDO_STATE;
    if (!send_msg(link->fd, turn ? COMMAND : BIND_REQ, in))
        link->error = "send";
    else if (!receive(link->fd, turn ? TOKEN_REPLY : BIND_REP, out))
        link->error = "receive";
    return link->error ? FIDO_DENIED : FIDO_OK;
}

static bool run_client(int device, int server, bool enroll, bool dual, const uint8_t tb[32]) {
    const char *pin = "123456";
    uint8_t fp[32], sample[64] = {0};
    FidoFrame challenge, response, result;
    if (fido_init() != FIDO_OK) return false;
    if (enroll && !receive(device, ISSUED, NULL)) return false;
    if (!read_file("device.fp", fp, sizeof fp)) return false;
    if (enroll && !setup_client(device, fp, pin)) return false;
    if (!send_msg(device, START, NULL) || !receive(device, READY, NULL) ||
        !send_msg(server, OPEN, NULL) || !receive(server, CHALLENGE_MSG, &challenge))
        return false;

    if (dual && !enroll) memset(sample, 0x03, sizeof sample);
    Link link = {.fd = device};
    FidoStatus rc = client_respond(rp, enroll, pin, fp, tb, dual ? sample : NULL,
                                   dual ? sizeof sample : 0, &challenge,
                                   exchange, &link, &response);
    if (rc != FIDO_OK) {
        send_msg(server, CANCEL, NULL);
        if (link.error)
            fprintf(stderr, "device %s failed, call %u\n", link.error, link.turn);
        fprintf(stderr, "client_respond status=%d\n", (int)rc);
        return false;
    }
    if (!send_msg(server, RESPONSE_MSG, &response) || !receive(server, RESULT, &result) ||
        result.len != 1 || result.data[0] > 1) {
        fputs("server result unknown\n", stderr);
        return false;
    }
    return result.data[0] == 1;
}

/* Start the authenticator and server as children, keeping the client in the
 * parent. Closing unused descriptors allows lost connections to signal EOF. */
static bool child_ok(pid_t pid) {
    int status;
    pid_t ret;
    do { ret = waitpid(pid, &status, 0); } while (ret < 0 && errno == EINTR);
    return ret == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool launch(bool enroll, bool dual) {
    int t[2], s[2];
    uint8_t tb[32];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, t) || socketpair(AF_UNIX, SOCK_STREAM, 0, s))
        return false;
    pid_t token = fork();
    if (token < 0) return false;
    if (token == 0) {
        close(t[0]); close(s[0]); close(s[1]);
        alarm(30);
        _exit(run_device(t[1], enroll) ? 0 : 1);
    }
    close(t[1]);
    /* Simulate a new protected connection shared only by client and server. */
    pid_t service = random32(tb) ? fork() : -1;
    if (service == 0) {
        close(t[0]); close(s[0]);
        alarm(30);
        _exit(run_server(s[1], enroll, dual, tb) ? 0 : 1);
    }
    close(s[1]);
    alarm(30);
    bool ok = service > 0 && run_client(t[0], s[0], enroll, dual, tb);
    close(t[0]); close(s[0]);
    bool device_ok = child_ok(token);
    bool server_ok = service > 0 && child_ok(service);
    alarm(0);
    return ok && device_ok && server_ok;
}

int main(int argc, char **argv) {
    if (argc != 4 || (strcmp(argv[1], "register") && strcmp(argv[1], "login")) ||
        (strcmp(argv[2], "single") && strcmp(argv[2], "dual"))) {
        fputs("usage: demo-roles_app register|login single|dual private-directory\n", stderr);
        return 2;
    }
    bool enroll = !strcmp(argv[1], "register");
    bool dual = !strcmp(argv[2], "dual");
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    umask(0077);
    if (!begin_run(argv[3], enroll, dual)) {
        fputs("check directory, mode, parameter set and pending state\n", stderr);
        return 1;
    }
    if (!launch(enroll, dual)) {
        fputs("operation incomplete, keep pending and reconcile stored state\n", stderr);
        return 1;
    }
    if (unlink("pending") || !sync_dir()) {
        fputs("state directory update failed\n", stderr);
        return 1;
    }
    puts(enroll ? "register OK" : "login OK");
    return 0;
}
