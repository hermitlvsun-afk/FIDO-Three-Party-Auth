#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { uint64_t reference[8], probe[8]; } Pair;
static double mean[512];
static FILE *open_data(const char *base, const char *dir, const char *name) {
    char path[4096];
    int n = snprintf(path,sizeof path,"%s/%s%s.txt",base,dir,name);
    assert(n>0 && (size_t)n<sizeof path);
    FILE *f=fopen(path,"r");
    if (!f) { perror(path); exit(1); }
    return f;
}
static double value(FILE *f) {
    double v;
    assert(fscanf(f,"%lf",&v)==1 && isfinite(v));
    return v;
}
static void evaluate(const char *base, const char *name) {
    char file[64];
    snprintf(file,sizeof file,"%s_features",name);
    FILE *f=open_data(base,"datasets_npy/",file);
    int declared,n,m,count=0,eligible=0;
    assert(fscanf(f,"%d",&declared)==1 && declared>0 && declared<40000);
    Pair *pairs=calloc(declared,sizeof *pairs);
    assert(pairs);
    while (fscanf(f,"%d",&n)==1) {
        assert(++count<=declared && n>0 && fscanf(f,"%d",&m)==1 && m==512);
        double sum[512]={0};
        for(int i=0;i<n;i++) for(int j=0;j<m;j++) {
            double v=value(f);
            if(i<4) sum[j]+=v;
            if(i==4) {
                uint64_t bit=UINT64_C(1)<<(j%64);
                if(sum[j]/4>mean[j]) pairs[eligible].reference[j/64]|=bit;
                if(v>mean[j]) pairs[eligible].probe[j/64]|=bit;
            }
        }
        if(n>=5) eligible++;
    }
    assert(feof(f) && count==declared && eligible>1);
    fclose(f);
    int hist[2][513]={{0}};
    for(int i=0;i<eligible;i++) for(int j=0;j<eligible;j++) {
        int d=0;
        for(int k=0;k<8;k++)
            d+=__builtin_popcountll(pairs[i].reference[k]^pairs[j].probe[k]);
        hist[i!=j][d]++;
    }
    free(pairs);
    for(int d=0;d<=512;d++)
        printf("%s,%d,%d,%d,%d,%d,%d\r\n",name,declared,count,eligible,d,hist[0][d],hist[1][d]);
}
int main(int argc,char **argv) {
    if(argc!=2) return 1;
    FILE *f=open_data(argv[1],"","expect_all_CASIA");
    for(int j=0;j<512;j++) mean[j]=value(f);
    fclose(f);
    printf("dataset,declared,parsed,eligible,distance,same,other\r\n");
    const char *names[]={"lfw","cfp","cmupie","colorferetfafb","facescrub"};
    for(int i=0;i<5;i++) {
        evaluate(argv[1],names[i]);
    }
    return fflush(stdout)!=0;
}
