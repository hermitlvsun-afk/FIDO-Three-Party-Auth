/* CSV times are nanoseconds. All summary statistics use microseconds. */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
enum { N=1000, COLS=15, GROUPS=5 };
typedef struct { double sorted[N], mean, sd; } Stats;
typedef struct { double col[COLS], auth[N]; Stats op[3]; } Run;
typedef struct { int parsed,n,g,b; } Set;
static const char *names[]={"lfw","cfp","cmupie","colorferetfafb","facescrub"};
static const char *stages[]={"生成挑战","CPace 绑定","构造应答","验证及清理"};
static const int levels[]={512,768,1024};
static Run mainrun[2];
static Stats difference;
static double extra[3][2];
static Set sets[GROUPS];
static int genuine[513],other[513];
static FILE *input(const char *dir,const char *file) {
    char path[1024];
    int n=snprintf(path,sizeof path,"%s/%s",dir,file);
    assert(n>0 && (size_t)n<sizeof path);
    FILE *f=fopen(path,"r");
    if(!f){perror(path);exit(1);}
    char header[512];
    assert(fgets(header,sizeof header,f));
    return f;
}
static int compare(const void *a,const void *b) {
    double x=*(const double*)a,y=*(const double*)b;
    return (x>y)-(x<y);
}
static void summarize(Stats *s) {
    double sum=0,ss=0;
    for(int i=0;i<N;i++) sum+=s->sorted[i];
    s->mean=sum/N;
    for(int i=0;i<N;i++){
        double v=s->sorted[i]-s->mean;
        ss+=v*v;
    }
    s->sd=sqrt(ss/(N-1));
    qsort(s->sorted,N,sizeof(double),compare);
}
static double percentile(const Stats *s,int p) {
    double pos=(N-1)*(p/100.0);
    int i=(int)pos;
    return s->sorted[i]+(pos-i)*(s->sorted[i+1]-s->sorted[i]);
}
static void timings(const char *dir,const char *name,Run r[2]){
    FILE *f=input(dir,name);
    int seen[2][N]={{0}},i,d,rows=0;
    while(fscanf(f,"%d,%d",&i,&d)==2){
        assert(i>=0 && i<N && (d==0||d==1) && !seen[d][i]);
        seen[d][i]=1;
        rows++;
        Run *u=&r[d];
        for(int j=2;j<COLS;j++){
            double ns;
            assert(fscanf(f,",%lf",&ns)==1 && isfinite(ns) && ns>=0);
            double us=ns/1000;
            u->col[j]+=us;
            if(j<11) u->op[j==2?0:j<7?1:2].sorted[i]+=us;
        }
        u->auth[i]=u->op[2].sorted[i];
    }
    assert(feof(f) && rows==2*N);
    fclose(f);
    for(d=0;d<2;d++){
        for(int j=2;j<COLS;j++) r[d].col[j]/=N;
        for(int j=0;j<3;j++) summarize(&r[d].op[j]);
        assert(r[d].op[1].mean>0 && r[d].op[2].mean>0);
    }
}
static void distances(const char *dir){
    FILE *f=input(dir,"distances.csv");
    for(int i=0;i<GROUPS;i++){
        Set *s=&sets[i];
        int gtotal=0,btotal=0;
        for(int t=0;t<=512;t++){
            int declared,parsed,n,d,g,b;
            char id[64];
            assert(fscanf(f," %63[^,],%d,%d,%d,%d,%d,%d",id,&declared,&parsed,&n,&d,&g,&b)==7);
            assert(!strcmp(id,names[i]) && d==t && declared==parsed && n>1 && n<=parsed && g>=0 && b>=0);
            if(!t){s->parsed=parsed;s->n=n;}
            assert(s->n==n && s->parsed==parsed);
            genuine[t]+=g; other[t]+=b;
            gtotal+=g; btotal+=b;
            if(t==150){s->g=gtotal;s->b=btotal;}
        }
        assert(gtotal==s->n && btotal==s->n*(s->n-1));
    }
    fclose(f);
    for(int t=1;t<=512;t++){
        genuine[t]+=genuine[t-1];other[t]+=other[t-1];
    }
}
static void interval(FILE *out,const Stats *s){
    double e=1.962*s->sd/sqrt(N);
    fprintf(out,"%.3f 至 %.3f",s->mean-e,s->mean+e);
}
static void field(FILE *out,const char *key,const Run *r){
    const Stats *a=&r->op[2];
    double reg=r->op[1].mean,auth=a->mean;
    const double *c=r->col;
    const char *op[]={"设备设置","注册","认证"};
    const char *end=" \\\\";
    if(!strcmp(key,"intro"))
        fprintf(out,"%.3f 微秒，认证均值为 %.3f 微秒，认证的第 95 百分位为 %.3f 微秒",reg,auth,percentile(a,95));
    else if(!strcmp(key,"stats")){
        for(int i=0;i<3;i++){
            const Stats *s=&r->op[i];
            fprintf(out,"%s%s & %.3f & %.3f & %.3f & %.3f & %.3f%s",i?"\n":"",op[i],s->mean,s->sd,
                    percentile(s,50),percentile(s,95),percentile(s,99),end);
        }
    }else if(!strcmp(key,"ci")) interval(out,a);
    else if(!strcmp(key,"stages")){
        for(int i=0;i<4;i++)
            fprintf(out,"%s%s & %.3f & %.3f & %.3f & %.3f%s",i?"\n":"",stages[i],
                    c[i+3],100*c[i+3]/reg,c[i+7],100*c[i+7]/auth,end);
    }else if(!strcmp(key,"bind")) fprintf(out,"%.3f",100*c[8]/auth);
    else if(!strcmp(key,"roles")){
        for(int i=0;i<2;i++){
            double token=c[11+2*i],server=c[12+2*i];
            fprintf(out,"%s%s & %.3f & %.3f & %.3f%s",i?"\n":"",op[i+1],token,server,
                    r->op[i+1].mean-token-server,end);
        }
    }else if(!strcmp(key,"curve")){
        for(int i=1;i<100;i++) fprintf(out,"%s(%d,%g)",i>1?" ":"",i,percentile(a,i));
    }else if(!strcmp(key,"tail"))
        fprintf(out,"%.3f 微秒。图中最高点对应 P99，全部观测中的最大值为 %.3f",percentile(a,99)-percentile(a,50),a->sorted[N-1]);
    else if(!strcmp(key,"levels")){
        for(int i=0;i<3;i++){
            double x=extra[i][0],y=extra[i][1];
            fprintf(out,"%sKyber%d & %.3f & %.3f & %.3f & %.3f%s",i?"\n":"",levels[i],x,y,y-x,y/x,end);
        }
    }else if(!strcmp(key,"delta")){
        fprintf(out,"%.3f 微秒，近似 95\\%% 置信区间为 ",difference.mean);
        interval(out,&difference);
    }else if(!strcmp(key,"top")){
        int k=0;
        for(int i=1;i<4;i++) if(c[7+i]>c[7+k]) k=i;
        fprintf(out,"%s，该阶段占认证均值的 %.3f",stages[k],100*c[7+k]/auth);
    }else if(!strcmp(key,"datasets")){
        for(int i=0;i<GROUPS;i++){
            Set s=sets[i];
            fprintf(out,"%s%s & %d & %d & %d & %.3f & %d & %d%s",i?"\n":"",names[i],
                    s.parsed,s.n,s.g,100.0*s.g/s.n,s.n*(s.n-1),s.b,end);
        }
    }else if(!strcmp(key,"counts"))
        fprintf(out,"%d/%d，异人误接受 %d/%d",genuine[150],genuine[512],other[150],other[512]);
    else if(!strcmp(key,"roc")){
        int first=1;
        for(int i=0;i<=512;i++){
            double far=100.0*other[i]/other[512];
            if(far>0 && far<=1){
                fprintf(out,"%s(%g,%g)",first?"":" ",far,100.0*genuine[i]/genuine[512]);
                first=0;
            }
        }
    }else if(!strcmp(key,"thresholds")){
        int threshold[]={120,135,145,150,155,165,180};
        for(int j=0;j<7;j++){
            int i=threshold[j];
            fprintf(out,"%s%d & %d & %d & %.3f & %.6f%s",j?"\n":"",i,genuine[512]-genuine[i],other[i],
                    100.0*genuine[i]/genuine[512],100.0*other[i]/other[512],end);
        }
    }else {fprintf(stderr,"Unknown template field %s\n",key);exit(1);}
}
static void render(const char *mode,const Run *r){
    char path[128];
    snprintf(path,sizeof path,"tools/templates/%s.tex",mode);
    FILE *in=fopen(path,"r");
    snprintf(path,sizeof path,"build/%s-performance.tex",mode);
    FILE *out=fopen(path,"w");
    assert(in && out);
    int ch;
    while((ch=fgetc(in))!=EOF){
        if(ch!='@') fputc(ch,out);
        else {
            char key[64];
            assert(fscanf(in,"%63[^@]",key)==1 && fgetc(in)=='@');
            field(out,key,r);
        }
    }
    assert(!ferror(in) && !ferror(out));
    fclose(in);
    assert(fclose(out)==0);
}
int main(int argc,char **argv){
    if(argc!=3) return 1;
    timings(argv[1],argv[2],mainrun);
    for(int i=0;i<N;i++) difference.sorted[i]=mainrun[1].auth[i]-mainrun[0].auth[i];
    summarize(&difference);
    for(int i=0;i<3;i++){
        Run tmp[2]={0};
        char file[64];
        snprintf(file,sizeof file,"kyber%d.csv",levels[i]);
        timings(argv[1],file,tmp);
        for(int d=0;d<2;d++) extra[i][d]=tmp[d].op[2].mean;
    }
    distances(argv[1]);
    render("single",&mainrun[0]);
    render("dual",&mainrun[1]);
}
