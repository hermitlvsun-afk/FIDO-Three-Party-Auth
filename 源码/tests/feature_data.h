/* Shared reader for the distance histograms and the public-API checks. */
#pragma once
#include "biometric.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

enum { DIMENSIONS = 512, FEATURE_BYTES = DIMENSIONS / 8 };
typedef struct { uint8_t reference[FEATURE_BYTES], probe[FEATURE_BYTES]; } FeaturePair;
typedef struct {
    int declared, eligible;
    FeaturePair *pairs;
} FeatureSet;
static const char *const datasets[] = {
    "lfw", "cfp", "cmupie", "colorferetfafb", "facescrub"
};

/* Never print input samples or individual identities on failure. */
static void data_error(const char *message) {
    fprintf(stderr, "Feature input: %s\n", message);
    exit(EXIT_FAILURE);
}

static FILE *data_open(const char *base, const char *dir, const char *name, const char *ext) {
    char path[4096];
    int length = snprintf(path, sizeof path, "%s/%s%s%s", base, dir, name, ext);
    if (length < 0 || (size_t)length >= sizeof path) data_error("path too long");
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "Cannot open %s%s%s. Check DATA_DIR.\n", dir, name, ext);
        exit(EXIT_FAILURE);
    }
    return f;
}

static double coordinate(FILE *f) {
    double x;
    if (fscanf(f, "%lf", &x) != 1 || !isfinite(x)) data_error("invalid or missing coordinate");
    return x;
}

static void data_end(FILE *f) {
    char extra;
    if (fscanf(f, " %c", &extra) != EOF || ferror(f)) data_error("unexpected trailing input");
    if (fclose(f)) data_error("read failed");
}

static void read_mean(const char *base, double mean[DIMENSIONS]) {
    FILE *f = data_open(base, "", "expect_all_CASIA", ".txt");
    for (int j = 0; j < DIMENSIONS; ++j) mean[j] = coordinate(f);
    data_end(f);
}

static FeatureSet read_dataset(const char *base, const char *name,
                               const double mean[DIMENSIONS]) {
    FILE *f = data_open(base, "datasets_npy/", name, "_features.txt");
    FeatureSet set = {0};
    if (fscanf(f, "%d", &set.declared) != 1 || set.declared < 2 || set.declared >= 40000)
        data_error("invalid identity count");
    set.pairs = calloc((size_t)set.declared, sizeof *set.pairs);
    if (!set.pairs) data_error("allocation failed");
    for (int i = 0; i < set.declared; ++i) {
        int samples, width;
        if (fscanf(f, "%d%d", &samples, &width) != 2 || samples < 1 || width != DIMENSIONS)
            data_error("invalid sample count or width");
        double sum[DIMENSIONS] = {0};
        FeaturePair *p = &set.pairs[set.eligible];
        for (int k = 0; k < samples; ++k) {
            for (int j = 0; j < DIMENSIONS; ++j) {
                double x = coordinate(f);
                if (k < 4) sum[j] += x;
                if (k == 4) {
                    bio_set(p->reference, j, sum[j] / 4 > mean[j]);
                    bio_set(p->probe, j, x > mean[j]);
                }
            }
        }
        if (samples >= 5) ++set.eligible;
    }
    data_end(f);
    if (set.eligible < 2) data_error("not enough eligible identities");
    return set;
}
