#include "patchcore.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

/* ---------- SHA-256 (FIPS 180-4) ---------- */
static const unsigned K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void block(unsigned h[8], const unsigned char *p){
    unsigned w[64],a,b,c,d,e,f,g,hh,t1,t2; int i;
    for(i=0;i<16;i++) w[i]=(unsigned)p[i*4]<<24|(unsigned)p[i*4+1]<<16|(unsigned)p[i*4+2]<<8|p[i*4+3];
    for(i=16;i<64;i++){
        unsigned s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        unsigned s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=h[0];b=h[1];c=h[2];d=h[3];e=h[4];f=h[5];g=h[6];hh=h[7];
    for(i=0;i<64;i++){
        t1=hh+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^(~e&g))+K[i]+w[i];
        t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c));
        hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
}
void wlu_sha256(const unsigned char *data, size_t n, unsigned char out[32]){
    unsigned h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    unsigned char tail[128]; size_t i, full=n/64, rem=n%64; unsigned long long bits=(unsigned long long)n*8;
    for(i=0;i<full;i++) block(h,data+i*64);
    memset(tail,0,sizeof tail); memcpy(tail,data+full*64,rem); tail[rem]=0x80;
    { size_t tl = (rem<56)?64:128;
      for(i=0;i<8;i++) tail[tl-1-i]=(unsigned char)(bits>>(8*i));
      block(h,tail); if(tl==128) block(h,tail+64); }
    for(i=0;i<8;i++){ out[i*4]=(unsigned char)(h[i]>>24); out[i*4+1]=(unsigned char)(h[i]>>16);
                      out[i*4+2]=(unsigned char)(h[i]>>8); out[i*4+3]=(unsigned char)h[i]; }
}
void wlu_hex(const unsigned char *d, size_t n, char *out){
    static const char *x="0123456789abcdef"; size_t i;
    for(i=0;i<n;i++){ out[i*2]=x[d[i]>>4]; out[i*2+1]=x[d[i]&15]; } out[n*2]=0;
}


unsigned wlu_os_from_version(unsigned major, unsigned minor, unsigned build){
    if(major==5 && (minor==1||minor==2)) return OSM_XP;
    if(major==6){ switch(minor){ case 0:return OSM_VISTA; case 1:return OSM_W7; case 2:return OSM_W8; case 3:return OSM_W81; } return 0; }
    if(major==10 && minor==0){
        static const struct { unsigned build, bit; } T[] = {
        {22000,OSM_W11_21H2},{22621,OSM_W11_22H2},{22631,OSM_W11_23H2},{26100,OSM_W11_24H2},
        {10240,OSM_W10_1507},
        {10586,OSM_W10_1511},
        {14393,OSM_W10_1607},
        {15063,OSM_W10_1703},
        {16299,OSM_W10_1709},
        {17134,OSM_W10_1803},
        {17763,OSM_W10_1809},
        {18362,OSM_W10_1903},
        {18363,OSM_W10_1909},
        {19041,OSM_W10_2004},
        {19042,OSM_W10_20H2},
        {19043,OSM_W10_21H1},
        {19044,OSM_W10_21H2},
        };
        unsigned i; for(i=0;i<sizeof T/sizeof T[0];i++) if(T[i].build==build) return T[i].bit;
    }
    return 0;
}

unsigned wlu_server_from_version(unsigned major, unsigned minor, unsigned build, int r2){
    if(major==5 && minor==2) return r2?OSM_S2003R2:OSM_S2003;
    if(major==6){ switch(minor){ case 0:return OSM_S2008; case 1:return OSM_S2008R2; case 2:return OSM_S2012; case 3:return OSM_S2012R2; } return 0; }
    if(major==10 && minor==0){ if(build==14393) return OSM_S2016; if(build==17763) return OSM_S2019; }
    return 0;
}
unsigned wlu_family(unsigned os){
    switch(os){ case OSM_S2003: case OSM_S2003R2: return OSM_XP; case OSM_S2008: return OSM_VISTA; case OSM_S2008R2: return OSM_W7;
        case OSM_S2012: return OSM_W8; case OSM_S2012R2: return OSM_W81; case OSM_S2016: return OSM_W10_1607; case OSM_S2019: return OSM_W10_1809; }
    return 0;
}
int wlu_server_arch_ok(unsigned os, int is64){ return (os & OSM_SERVER_ALL) ? (is64 ? 1 : 0) : 1; }
/* ---------- parser ---------- */
static int hexval(int c){ if(c>='0'&&c<='9')return c-'0'; c=tolower(c); if(c>='a'&&c<='f')return c-'a'+10; return -1; }
static int parse_hexbytes(const char *s, unsigned char *out, int max){
    int n=0; while(*s){ while(*s==' '||*s=='\t') s++; if(!*s) break;
        int a=hexval(s[0]), b=s[0]?hexval(s[1]):-1; if(a<0||b<0||n>=max) return -1;
        out[n++]=(unsigned char)(a*16+b); s+=2; if(*s && *s!=' ' && *s!='\t') return -1; }
    return n;
}
static unsigned os_bit(const char *t){
    if(!strcmp(t,"xp"))return OSM_XP; if(!strcmp(t,"vista"))return OSM_VISTA; if(!strcmp(t,"7"))return OSM_W7;
    if(!strcmp(t,"8"))return OSM_W8; if(!strcmp(t,"8.1"))return OSM_W81;
    if(!strcmp(t,"11-21h2"))return OSM_W11_21H2; if(!strcmp(t,"11-22h2"))return OSM_W11_22H2; if(!strcmp(t,"11-23h2"))return OSM_W11_23H2;
    if(!strcmp(t,"11-24h2"))return OSM_W11_24H2;
    if(!strcmp(t,"2003"))return OSM_S2003; if(!strcmp(t,"2003r2"))return OSM_S2003R2; if(!strcmp(t,"2008"))return OSM_S2008;
    if(!strcmp(t,"2008r2"))return OSM_S2008R2; if(!strcmp(t,"2012"))return OSM_S2012; if(!strcmp(t,"2012r2"))return OSM_S2012R2;
    if(!strcmp(t,"2016"))return OSM_S2016; if(!strcmp(t,"2019"))return OSM_S2019;
    if(!strcmp(t,"10-1507"))return OSM_W10_1507;
    if(!strcmp(t,"10-1511"))return OSM_W10_1511;
    if(!strcmp(t,"10-1607"))return OSM_W10_1607;
    if(!strcmp(t,"10-1703"))return OSM_W10_1703;
    if(!strcmp(t,"10-1709"))return OSM_W10_1709;
    if(!strcmp(t,"10-1803"))return OSM_W10_1803;
    if(!strcmp(t,"10-1809"))return OSM_W10_1809;
    if(!strcmp(t,"10-1903"))return OSM_W10_1903;
    if(!strcmp(t,"10-1909"))return OSM_W10_1909;
    if(!strcmp(t,"10-2004"))return OSM_W10_2004;
    if(!strcmp(t,"10-20h2"))return OSM_W10_20H2;
    if(!strcmp(t,"10-21h1"))return OSM_W10_21H1;
    if(!strcmp(t,"10-21h2"))return OSM_W10_21H2;
    return 0;
}
static void trim(char *s){ size_t n=strlen(s); while(n&&(s[n-1]=='\r'||s[n-1]=='\n'||s[n-1]==' '||s[n-1]=='\t')) s[--n]=0; }

#define FAIL(...) do{ if(err) snprintf(err,errlen,__VA_ARGS__); return -1; }while(0)

int wlu_parse(const char *text, wlu_patch *out, int max, char *err, size_t errlen){
    int count=0, lineno=0; wlu_patch *cur=NULL; const char *p=text;
    while(*p){
        char line[512]; size_t n=0; lineno++;
        while(*p && *p!='\n'){ if(n<sizeof line-1) line[n++]=*p; p++; } if(*p=='\n') p++;
        line[n]=0; trim(line);
        char *s=line; while(*s==' '||*s=='\t') s++;
        if(!*s || *s=='#') continue;
        char *arg=s; while(*arg && *arg!=' ' && *arg!='\t') arg++;
        if(*arg){ *arg++=0; while(*arg==' '||*arg=='\t') arg++; }
        if(!strcmp(s,"patch")){
            if(cur) FAIL("line %d: 'patch' inside patch",lineno);
            if(count>=max) FAIL("line %d: too many patches",lineno);
            cur=&out[count]; memset(cur,0,sizeof *cur); strncpy(cur->id,arg,sizeof cur->id-1);
            if(!*cur->id) FAIL("line %d: patch needs an id",lineno);
        } else if(!cur){ FAIL("line %d: '%s' outside patch",lineno,s);
        } else if(!strcmp(s,"title")){ strncpy(cur->title,arg,sizeof cur->title-1);
        } else if(!strcmp(s,"os")){
            char *t=strtok(arg," \t"); while(t){ unsigned b=os_bit(t); if(!b) FAIL("line %d: unknown os '%s'",lineno,t); cur->osmask|=b; t=strtok(NULL," \t"); }
        } else if(!strcmp(s,"arch")){
            if(!strcmp(arg,"x86")) cur->arch=1; else if(!strcmp(arg,"x64")) cur->arch=2; else if(!strcmp(arg,"any")) cur->arch=0;
            else FAIL("line %d: bad arch",lineno);
        } else if(!strcmp(s,"file")){ strncpy(cur->file,arg,sizeof cur->file-1);
        } else if(!strcmp(s,"sha256-before")||!strcmp(s,"sha256-after")){
            unsigned char h[32]; if(strlen(arg)!=64||parse_hexbytes(arg,h,0)==-1){
                /* parse 64 hex chars without spaces */
                int i; for(i=0;i<32;i++){ int a=hexval(arg[i*2]), b=a<0?-1:hexval(arg[i*2+1]); if(strlen(arg)!=64||a<0||b<0) FAIL("line %d: bad sha256",lineno); h[i]=(unsigned char)(a*16+b); } }
            if(s[7]=='b'){ memcpy(cur->sha_before,h,32); cur->has_before=1; } else { memcpy(cur->sha_after,h,32); cur->has_after=1; }
        } else if(!strcmp(s,"edit")){
            /* edit <offset-hex> <expected bytes> -> <new bytes> */
            char *arrow=strstr(arg,"->"); if(!arrow) FAIL("line %d: edit needs '->'",lineno);
            *arrow=0; arrow+=2;
            char *offs=arg; char *sp=offs; while(*sp&&*sp!=' '&&*sp!='\t') sp++; if(*sp) *sp++=0;
            if(cur->nedits>=WLU_MAX_EDITS) FAIL("line %d: too many edits",lineno);
            wlu_edit *e=&cur->e[cur->nedits]; char *endp; e->off=strtoul(offs,&endp,16);
            if(*endp||!*offs) FAIL("line %d: bad offset",lineno);
            int a=parse_hexbytes(sp,e->exp,32), b=parse_hexbytes(arrow,e->neu,32);
            if(a<=0||b<=0||a!=b) FAIL("line %d: expected/new byte lists must be non-empty and equal length",lineno);
            e->len=a; cur->nedits++;
        } else if(!strcmp(s,"end")){
            if(!cur->file[0]) FAIL("patch %s: no file",cur->id);
            if(!cur->nedits) FAIL("patch %s: no edits",cur->id);
            if(!cur->osmask) cur->osmask=OSM_ALL;
            if(!cur->has_before) FAIL("patch %s: sha256-before is mandatory",cur->id);
            count++; cur=NULL;
        } else FAIL("line %d: unknown directive '%s'",lineno,s);
    }
    if(cur) FAIL("unterminated patch %s",cur->id);
    return count;
}

/* ---------- apply ---------- */
static int edits_match(const wlu_patch *p, const unsigned char *buf, size_t len, int useNew){
    int i; for(i=0;i<p->nedits;i++){ const wlu_edit *e=&p->e[i];
        if((size_t)e->off+e->len>len) return 0;
        if(memcmp(buf+e->off, useNew?e->neu:e->exp, e->len)) return 0; }
    return 1;
}
int wlu_apply_buf(const wlu_patch *p, unsigned char *buf, size_t len){
    unsigned char h[32]; int i;
    if(edits_match(p,buf,len,1)) return WLU_ALREADY;
    wlu_sha256(buf,len,h);
    if(memcmp(h,p->sha_before,32)) return WLU_NOTAPPLICABLE;
    if(!edits_match(p,buf,len,0)) return WLU_NOTAPPLICABLE;
    for(i=0;i<p->nedits;i++) memcpy(buf+p->e[i].off,p->e[i].neu,p->e[i].len);
    if(p->has_after){ wlu_sha256(buf,len,h);
        if(memcmp(h,p->sha_after,32)){ wlu_revert_buf(p,buf,len); return WLU_RESULT_BAD; } }
    return WLU_APPLIED;
}
int wlu_revert_buf(const wlu_patch *p, unsigned char *buf, size_t len){
    int i; for(i=0;i<p->nedits;i++) if((size_t)p->e[i].off+p->e[i].len<=len) memcpy(buf+p->e[i].off,p->e[i].exp,p->e[i].len);
    return 0;
}
