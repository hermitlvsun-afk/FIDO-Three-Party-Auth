/* Read one original feature file from stdin. Keep the original decimal tokens. */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
int main(void) {
    int subjects, n, width;
    char token[128];
    if (scanf("%d",&subjects)!=1 || subjects<1) return 1;
    printf("%d\n",subjects);
    for(int i=0;i<subjects;i++) {
        if(scanf("%d%d",&n,&width)!=2 || n<1 || width!=512) return 1;
        printf("%d\n512\n", n<5?n:5);
        for(int j=0;j<n;j++) for(int k=0;k<512;k++) {
            if(scanf("%127s",token)!=1) return 1;
            if(j<5) {
                char *end;
                double x=strtod(token,&end);
                if(*end || !isfinite(x)) return 1;
                puts(token);
            }
        }
    }
    return scanf("%127s",token)!=EOF || ferror(stdin) || fflush(stdout)!=0;
}
