#include "../feature_data.h"

/* Histograms include every ordered pair within each dataset. */
static void evaluate(const char *name, const FeatureSet *set) {
    int hist[2][DIMENSIONS + 1] = {{0}};
    for (int i = 0; i < set->eligible; ++i) {
        for (int j = 0; j < set->eligible; ++j) {
            unsigned d = bio_distance(set->pairs[i].reference, set->pairs[j].probe);
            ++hist[i != j][d];
        }
    }
    /* The reader requires exactly the declared number of identities. */
    for (int d = 0; d <= DIMENSIONS; ++d)
        printf("%s,%d,%d,%d,%d,%d,%d\r\n", name, set->declared, set->declared,
               set->eligible, d, hist[0][d], hist[1][d]);
}

int main(int argc, char **argv) {
    if (argc != 2) return EXIT_FAILURE;
    double mean[DIMENSIONS];
    read_mean(argv[1], mean);
    printf("dataset,declared,parsed,eligible,distance,same,other\r\n");
    for (size_t i = 0; i < sizeof datasets / sizeof *datasets; ++i) {
        FeatureSet set = read_dataset(argv[1], datasets[i], mean);
        evaluate(datasets[i], &set);
        free(set.pairs);
    }
    return ferror(stdout) || fflush(stdout) != 0;
}
