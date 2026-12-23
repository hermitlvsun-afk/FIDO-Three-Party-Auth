/* CSV times are nanoseconds. All summary statistics use microseconds. */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
enum { N=1000, COLS=15, GROUPS=5 };
typedef struct { double sorted[N], mean, sd; } Stats;
typedef struct { double col[COLS], auth[N]; Stats op[3]; } Run;
typedef struct { int parsed,n,g,b; } Set;
static const char *names[]={"lfw","cfp","cmupie","colorferetfafb","facescrub"};
static const char *display[]={"LFW","CFP","CMU PIE","Color FERET","FaceScrub"};
static const char *stages[]={"生成挑战","TEMPO 绑定","构造应答","验证及清理"};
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
    const char *schema=!strcmp(file,"distances.csv") ?
        "dataset,declared,parsed,eligible,distance,same,other" :
        !strncmp(file,"web",3) ? "trial,dual,token_ns,client_ns,server_ns,total_ns" :
        "trial,dual,setup_ns,reg_begin,reg_bind,reg_response,reg_verify,"
        "auth_begin,auth_bind,auth_response,auth_verify,reg_T,reg_S,auth_T,auth_S";
    if(!fgets(header,sizeof header,f)) { fprintf(stderr,"Missing header in %s\n",path); exit(1); }
    header[strcspn(header,"\r\n")]=0;
    if(strcmp(header,schema)) { fprintf(stderr,"Unexpected columns in %s\n",path); exit(1); }
    return f;
}
typedef struct {
    int kem,pk,sk,ct,box,bytes[2][2][4];
    char platform[256],compiler[256],flags[512];
} Profile;
static Profile main_profile,group[3];
static double web[3][2][4];
static const char *primary;

static void read_line(FILE *f,char *buf,size_t n) {
    if(!fgets(buf,n,f) || !strchr(buf,'\n')) { fputs("Invalid benchmark metadata\n",stderr); exit(1); }
    buf[strcspn(buf,"\r\n")]=0;
}
static void profile(const char *dir,const char *stem,int expected,Profile *p) {
    char name[1024],end[8];
    snprintf(name,sizeof name,"%s/%s.meta",dir,stem);
    FILE *f=fopen(name,"r");
    if(!f) { perror(name); exit(1); }
    assert(fscanf(f,"%d%d%d%d%d",&p->kem,&p->pk,&p->sk,&p->ct,&p->box)==5);
    assert((p->kem==512||p->kem==768||p->kem==1024) && (!expected||p->kem==expected));
    for(int d=0;d<2;d++) for(int op=0;op<2;op++) for(int j=0;j<4;j++) {
        int *x=&p->bytes[d][op][j];
        assert(fscanf(f,"%d",x)==1 && *x>0 && *x<65536);
    }
    read_line(f,end,sizeof end);
    read_line(f,p->platform,sizeof p->platform);
    read_line(f,p->compiler,sizeof p->compiler);
    read_line(f,p->flags,sizeof p->flags);
    fclose(f);
}
static void tex_text(FILE *f,const char *s) {
    for(;*s;s++) {
        if(strchr("&%$#_{}",*s)) fputc('\\',f);
        if(*s=='\\') fputs("\\textbackslash{}",f);
        else if(*s=='^') fputs("\\textasciicircum{}",f);
        else if(*s=='~') fputs("\\textasciitilde{}",f);
        else fputc(*s,f);
    }
}
static int total(const Profile *p,int d,int op) {
    const int *a=p->bytes[d][op];
    return a[0]+a[1]+a[2]+a[3];
}
/* Reject invalid observations before aggregation. Use the same integer
 * nanosecond and role limits as tools/check-repeat.awk. */
static void invalid(const char *name,int line) {
    fprintf(stderr,"Invalid benchmark record in %s at line %d\n",name,line);
    exit(EXIT_FAILURE);
}
static int read_times(FILE *f,const char *name,int line,uint64_t *v,int fields,
                      int seen[2][N]) {
    const uint64_t max_exact=UINT64_C(9007199254740991);
    int c=fgetc(f);
    if(c==EOF && feof(f)) return 0;
    for(int j=0;j<fields;j++) {
        if(c<'0' || c>'9') invalid(name,line);
        v[j]=0;
        do {
            unsigned digit=(unsigned)(c-'0');
            if(v[j]>(max_exact-digit)/10) invalid(name,line);
            v[j]=v[j]*10+digit;
            c=fgetc(f);
            if(j==1) break;  /* mode is one digit */
        } while(c>='0' && c<='9');
        if(j>=2 && v[j]==0) invalid(name,line);
        if(j+1<fields) {
            if(c!=',') invalid(name,line);
            c=fgetc(f);
        } else if(c!='\n' && !(c==EOF && feof(f))) invalid(name,line);
    }
    if(v[0]>=N || v[1]>1 || seen[v[1]][v[0]]++) invalid(name,line);
    return 1;
}
static void web_times(const char *dir,int k) {
    int seen[2][N]={{0}},rows=0;
    char stem[48],name[64];
    snprintf(stem,sizeof stem,"web%d",levels[k]);
    Profile pr;
    profile(dir,stem,levels[k],&pr);
    assert(!strcmp(group[k].platform,pr.platform) && !strcmp(group[k].compiler,pr.compiler)
           && !strcmp(group[k].flags,pr.flags));
    snprintf(name,sizeof name,"%s.csv",stem);
    FILE *f=input(dir,name);
    uint64_t v[6];
    while(read_times(f,name,rows+2,v,6,seen)) {
        if(v[5]!=v[2]+v[3]+v[4]) invalid(name,rows+2);
        for(int j=0;j<4;j++) web[k][v[1]][j]+=v[j+2]/(N*1000.0);
        rows++;
    }
    if(rows!=2*N) invalid(name,rows+2);
    fclose(f);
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
    int seen[2][N]={{0}},rows=0;
    uint64_t v[COLS];
    while(read_times(f,name,rows+2,v,COLS,seen)) {
        if(v[11]>v[4]+v[5] || v[12]>v[3]+v[6] ||
           v[13]>v[8]+v[9] || v[14]>v[7]+v[10]) invalid(name,rows+2);
        int i=(int)v[0];
        Run *u=&r[v[1]];
        for(int j=2;j<COLS;j++) {
            double us=v[j]/1000.0;
            u->col[j]+=us;
            if(j<11) u->op[j==2?0:j<7?1:2].sorted[i]+=us;
        }
        u->auth[i]=u->op[2].sorted[i];
        rows++;
    }
    if(rows!=2*N) invalid(name,rows+2);
    fclose(f);
    for(int d=0;d<2;d++){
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
    int d=r==&mainrun[1];
    const Profile *p=&main_profile;
    if(!strcmp(key,"parameter")) fprintf(out,"%d",p->kem);
    else if(!strcmp(key,"source")) fprintf(out,"%s.csv",primary);
    else if(!strcmp(key,"environment")) {
        tex_text(out,p->platform); fputs("，",out);
        tex_text(out,p->compiler); fputs("，C11，",out);
        tex_text(out,p->flags);
    } else if(!strcmp(key,"comparison")) {
        int higher=0,lower=0;
        for(int k=0;k<3;k++) {
            long long delta=llround(1000*extra[k][1])-llround(1000*extra[k][0]);
            higher+=delta>0; lower+=delta<0;
        }
        fprintf(out,"按表~\\ref{tab:t5} 所示精度，双因子认证均值高于单因子的有 %d 组，低于的有 %d 组，持平的有 %d 组。",higher,lower,3-higher-lower);
    } else if(!strcmp(key,"directions")) {
        const char *names4[]={"S $\\to$ C & 挑战与操作标志","C $\\to$ T & 绑定请求、命令与认证标签",
                              "T $\\to$ C & 绑定应答及认证器响应消息","C $\\to$ S & 客户端提交的响应"};
        for(int j=0;j<4;j++) fprintf(out,"%s & %d & %d%s\n",names4[j],p->bytes[d][0][j],p->bytes[d][1][j],end);
        fprintf(out,"合计 & & %d & %d%s",total(p,d,0),total(p,d,1),end);
    } else if(!strcmp(key,"storage")) {
        for(int k=0;k<3;k++) {
            const Profile *q=group+k;
            fprintf(out,"%s%d & %d & %d & %d & %d%s",k?"\n":"",q->kem,total(q,d,0),total(q,d,1),
                    q->sk+104+64*d,q->pk+72+d*q->box,end);
        }
    } else if(!strcmp(key,"web")) {
        for(int k=0;k<3;k++) {
            const double *w=web[k][d];
            fprintf(out,"%s%d & %.3f & %.2f & %.2f & %.2f & %.2f%s",k?"\n":"",levels[k],
                    w[0],w[1],w[2],w[3],extra[k][d],end);
        }
    } else if(!strcmp(key,"intro"))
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
            fprintf(out,"%sML-KEM-%d & %.2f & %.2f & %.2f & %.2f%s",i?"\n":"",levels[i],x,y,y-x,y/x,end);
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
            fprintf(out,"%s%s & %d & %d & %d & %.3f & %d & %d%s",i?"\n":"",display[i],
                    s.parsed,s.n,s.g,100.0*s.g/s.n,s.n*(s.n-1),s.b,end);
        }
    }else if(!strcmp(key,"allpairs")){
        int parsed=0;
        for(int i=0;i<GROUPS;i++) parsed+=sets[i].parsed;
        fprintf(out,"合计 & %d & %d & %d & %.3f & %d & %d%s",parsed,
            genuine[512],genuine[150],100.0*genuine[150]/genuine[512],other[512],other[150],end);
    }else if(!strcmp(key,"operating"))
        fprintf(out,"(%.10f,%.6f)",100.0*other[150]/other[512],100.0*genuine[150]/genuine[512]);
    else if(!strcmp(key,"tarvalue")) fprintf(out,"%.3f",100.0*genuine[150]/genuine[512]);
    else if(!strcmp(key,"farvalue")) fprintf(out,"%.6f",100.0*other[150]/other[512]);
    else if(!strcmp(key,"changes")){
        fprintf(out,"阈值从 145 调至 150 后，误拒绝从 %d 次变为 %d 次，",
                genuine[512]-genuine[145],genuine[512]-genuine[150]);
        if(other[145]==other[150]) fprintf(out,"误接受仍为 %d 次。",other[150]);
        else fprintf(out,"误接受从 %d 次变为 %d 次。",other[145],other[150]);
    }
    else if(!strcmp(key,"counts"))
        fprintf(out,"%d/%d，误接受 %d/%d",genuine[150],genuine[512],other[150],other[512]);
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
    snprintf(path,sizeof path,"tools/templates/%s-supplement.tex",mode);
    FILE *in=fopen(path,"r");
    snprintf(path,sizeof path,"build/%s-supplement.tex",mode);
    FILE *out=fopen(path,"w");
    assert(in && out);
    int ch;
    while((ch=fgetc(in))!=EOF){
        if(ch!='@') fputc(ch,out);
        else {
            int next=fgetc(in);
            if(next=='{') { fputs("@{",out); continue; }
            assert(next!=EOF && ungetc(next,in)!=EOF);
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
    primary=!strcmp(argv[2],"raw.csv")?"raw":"repeat";
    profile(argv[1],primary,0,&main_profile);
    timings(argv[1],argv[2],mainrun);
    for(int i=0;i<N;i++) difference.sorted[i]=mainrun[1].auth[i]-mainrun[0].auth[i];
    summarize(&difference);
    for(int i=0;i<3;i++){
        Run tmp[2]={0};
        char file[64];
        snprintf(file,sizeof file,"mlkem%d.csv",levels[i]);
        char stem[32];
        snprintf(stem,sizeof stem,"mlkem%d",levels[i]);
        profile(argv[1],stem,levels[i],&group[i]);
        web_times(argv[1],i);
        timings(argv[1],file,tmp);
        for(int d=0;d<2;d++) extra[i][d]=tmp[d].op[2].mean;
    }
    distances(argv[1]);
    render("dual",&mainrun[1]);
}
