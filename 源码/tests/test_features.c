/* Public-API consistency test for all eligible identities. The only output
 * is an aggregate CSV. No images, coordinates or identity labels are logged. */
#include "fido.h"
#include "feature_data.h"
#include <string.h>

enum { THRESHOLD = 150 };
static const char rp[] = "example.org", pin[] = "123456";

static bool present(void *ctx, const char *site, bool enroll) {
    (void)ctx;
    (void)enroll;
    return !strcmp(site, rp) || !strcmp(site, FIDO_SETUP_CONTEXT);
}

static size_t relay(void *ctx, MessageKind kind, const uint8_t *src,
                    uint8_t *dest, size_t length) {
    if (kind == RESPONSE) ++*(unsigned *)ctx;
    memcpy(dest, src, length);
    return length;
}

static FidoStatus forward(void *op, const FidoFrame *in, FidoFrame *out) {
    return device_step(op, in, out);
}

typedef struct {
    Device *device;
    Server *server;
    uint8_t fingerprint[32];
    unsigned responses;
    bool split;
} Fixture;

static FidoStatus exchange(Fixture *f, bool enroll, const uint8_t *feature, uint8_t round) {
    const uint8_t channel[32] = {round}; /* Simulated connection per operation. */
    if (!f->split) {
        f->responses = 0;
        FidoStatus rc = transact(f->server, f->device, rp, pin, channel, sizeof channel,
                                 enroll, feature, FEATURE_BYTES, NULL);
        /* A failed exchange before submission is never a feature rejection. */
        return f->responses == 1 ? rc : FIDO_INTERNAL;
    }
    DeviceOp *device = NULL;
    ServerOp *server = NULL;
    FidoFrame challenge, response;
    if (server_start(f->server, channel, enroll, &server, &challenge) != FIDO_OK)
        return FIDO_INTERNAL;
    if (device_start(f->device, rp, enroll, &device) != FIDO_OK) {
        server_finish(server, NULL);
        return FIDO_INTERNAL;
    }
    FidoStatus rc = client_respond(rp, enroll, pin, f->fingerprint, channel,
                                   feature, FEATURE_BYTES, &challenge, forward, device, &response);
    if (device_finish(device) != FIDO_OK || rc != FIDO_OK) {
        server_finish(server, NULL);
        return FIDO_INTERNAL;
    }
    return server_finish(server, &response);
}

static FidoStatus exercise(const FeaturePair *pair, bool split) {
    Fixture f = {.split = split};
    FidoStatus result = FIDO_INTERNAL;
    f.device = device_issue(present, NULL, f.fingerprint);
    f.server = server_new(rp, true, THRESHOLD);
    if (!f.device || !f.server || provision(f.device, f.fingerprint, pin) != FIDO_OK)
        goto done;
    if (!split && device_transport(f.device, relay, &f.responses) != FIDO_OK) goto done;
    if (exchange(&f, true, pair->reference, 1) != FIDO_OK) goto done;
    result = exchange(&f, false, pair->probe, 2);
    /* Confirm that an account with a rejected probe works with its reference.
     * This positive control is not part of the held-out sample count. */
    if (result == FIDO_DENIED && exchange(&f, false, pair->reference, 3) != FIDO_OK)
        result = FIDO_INTERNAL;
done:
    device_free(f.device);
    server_free(f.server);
    return result;
}

static int check_dataset(const char *name, const FeatureSet *set) {
    int expected = 0, combined = 0, roles = 0, mismatches = 0;
    for (int i = 0; i < set->eligible; ++i) {
        const FeaturePair *pair = &set->pairs[i];
        unsigned d = bio_distance(pair->reference, pair->probe);
        FidoStatus want = d <= THRESHOLD ? FIDO_OK : FIDO_DENIED;
        FidoStatus a = exercise(pair, false), b = exercise(pair, true);
        expected += want == FIDO_OK;
        combined += a == FIDO_OK;
        roles += b == FIDO_OK;
        mismatches += a != want || b != want;
    }
    printf("%s,%d,%d,%d,%d,%d\n", name, set->eligible, expected, combined, roles, mismatches);
    if (mismatches) fprintf(stderr, "%s: %d feature flow mismatches\n", name, mismatches);
    return mismatches;
}

int main(int argc, char **argv) {
    if (argc != 2 || fido_init() != FIDO_OK) return EXIT_FAILURE;
    double mean[DIMENSIONS];
    read_mean(argv[1], mean);
    puts("dataset,eligible,expected_accept,transact_accept,roles_accept,mismatches");
    int errors = 0;
    for (size_t i = 0; i < sizeof datasets / sizeof *datasets; ++i) {
        FeatureSet set = read_dataset(argv[1], datasets[i], mean);
        errors += check_dataset(datasets[i], &set);
        free(set.pairs);
    }
    return errors || ferror(stdout) || fflush(stdout) != 0;
}
