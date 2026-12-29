#include "patchcore2.h"

void *memcpy(void *, const void *, size_t); void *memset(void *, int, size_t); int memcmp(const void *, const void *, size_t);

/* ---------- tiny string helpers (no libc) ---------- */
static int c_len(const char *s){ int n=0; while(s[n]) n++; return n; }
static int c_eq(const char *a, const char *b){ while(*a && *a==*b){ a++; b++; } return *a==*b; }
static void c_cpy(char *d, const char *s, int max){ int i=0; while(s[i] && i<max-1){ d[i]=s[i]; i++; } d[i]=0; }
static int hexval(int c){ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; }
static int is_ws(int c){ return c==' '||c=='\t'; }

/* ---------- version mapping ---------- */
unsigned wlu2_os_from_version(unsigned platform, unsigned major, unsigned minor, unsigned build){
    build &= 0xFFFFu;                                   /* Win9x keeps the real build in the low word */
    if(platform==1 && major==4){
        if(minor==0)  return OSM_95;
        if(minor==10) return build>=2183 ? OSM_98SE : OSM_98;   /* 98 = 1998, 98 SE = 2222 */
        if(minor==90) return OSM_ME;
    }
    if(platform==2){ if(major==4 && minor==0) return OSM_NT4; if(major==5 && minor==0) return OSM_2000; }
    return 0;
}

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
    for(i=16;i<64;i++){ unsigned s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3), s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=h[0];b=h[1];c=h[2];d=h[3];e=h[4];f=h[5];g=h[6];hh=h[7];
    for(i=0;i<64;i++){
        t1=hh+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^(~e&g))+K[i]+w[i];
        t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c));
        hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
}
void wlu_sha256(const unsigned char *data, size_t n, unsigned char out[32]){
    unsigned h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    unsigned char tail[128]; size_t i, full=n/64, rem=n%64; unsigned long long bits=(unsigned long long)n*8;
    for(i=0;i<full;i++) block(h,data+i*64);
    memset(tail,0,sizeof tail); memcpy(tail,data+full*64,rem); tail[rem]=0x80;
    { size_t tl=(rem<56)?64:128; for(i=0;i<8;i++) tail[tl-1-i]=(unsigned char)(bits>>(8*i)); block(h,tail); if(tl==128) block(h,tail+64); }
    for(i=0;i<8;i++){ out[i*4]=(unsigned char)(h[i]>>24); out[i*4+1]=(unsigned char)(h[i]>>16); out[i*4+2]=(unsigned char)(h[i]>>8); out[i*4+3]=(unsigned char)h[i]; }
}
void wlu_hex(const unsigned char *d, size_t n, char *out){
    static const char x[]="0123456789abcdef"; size_t i; for(i=0;i<n;i++){ out[i*2]=x[d[i]>>4]; out[i*2+1]=x[d[i]&15]; } out[n*2]=0;
}

/* ---------- parser ---------- */
static void seterr(char *err, size_t errlen, int line, const char *msg){
    char num[12]; int n=0, i, l; char *o=err; size_t room;
    if(!err||!errlen) return;
    if(line>0){ int v=line; char t[12]; int tn=0; while(v){ t[tn++]=(char)('0'+v%10); v/=10; } while(tn) num[n++]=t[--tn]; }
    num[n]=0; room=errlen;
    if(line>0){ const char *p="line "; for(i=0;p[i]&&room>1;i++){ *o++=p[i]; room--; } for(i=0;i<n&&room>1;i++){ *o++=num[i]; room--; } if(room>2){ *o++=':'; *o++=' '; room-=2; } }
    l=c_len(msg); for(i=0;i<l&&room>1;i++){ *o++=msg[i]; room--; } *o=0;
}
static int parse_hexbytes(const char *s, unsigned char *out, int max){
    int n=0; while(*s){ int a,b; while(is_ws(*s)) s++; if(!*s) break;
        a=hexval(s[0]); b=s[0]?hexval(s[1]):-1; if(a<0||b<0||n>=max) return -1;
        out[n++]=(unsigned char)(a*16+b); s+=2; if(*s && !is_ws(*s)) return -1; }
    return n;
}
static int parse_sha(const char *s, unsigned char out[32]){
    int i; if(c_len(s)!=64) return 0;
    for(i=0;i<32;i++){ int a=hexval(s[i*2]), b=hexval(s[i*2+1]); if(a<0||b<0) return 0; out[i]=(unsigned char)(a*16+b); }
    return 1;
}
static unsigned os_bit(const char *t){
    if(c_eq(t,"95")) return OSM_95; if(c_eq(t,"98")) return OSM_98; if(c_eq(t,"98se")) return OSM_98SE;
    if(c_eq(t,"me")) return OSM_ME; if(c_eq(t,"nt4")) return OSM_NT4; if(c_eq(t,"2000")) return OSM_2000; return 0;
}

int wlu_parse(const char *text, wlu_patch *out, int max, char *err, size_t errlen){
    int count=0, lineno=0; wlu_patch *cur=0; const char *p=text;
    while(*p){
        char line[512]; int n=0; char *s,*arg;
        lineno++;
        while(*p && *p!='\n'){ if(n<(int)sizeof line-1) line[n++]=*p; p++; } if(*p=='\n') p++;
        line[n]=0; while(n && (line[n-1]=='\r'||line[n-1]==' '||line[n-1]=='\t')) line[--n]=0;
        s=line; while(is_ws(*s)) s++;
        if(!*s || *s=='#') continue;
        arg=s; while(*arg && !is_ws(*arg)) arg++;
        if(*arg){ *arg++=0; while(is_ws(*arg)) arg++; }
        if(c_eq(s,"patch")){
            if(cur){ seterr(err,errlen,lineno,"'patch' inside patch"); return -1; }
            if(count>=max){ seterr(err,errlen,lineno,"too many patches"); return -1; }
            cur=&out[count]; memset(cur,0,sizeof *cur); c_cpy(cur->id,arg,sizeof cur->id);
            if(!cur->id[0]){ seterr(err,errlen,lineno,"patch needs an id"); return -1; }
        } else if(!cur){ seterr(err,errlen,lineno,"directive outside patch"); return -1;
        } else if(c_eq(s,"title")){ c_cpy(cur->title,arg,sizeof cur->title);
        } else if(c_eq(s,"os")){
            while(*arg){ char *w=arg; unsigned b; while(*arg && !is_ws(*arg)) arg++; if(*arg){ *arg++=0; while(is_ws(*arg)) arg++; }
                b=os_bit(w); if(!b){ seterr(err,errlen,lineno,"unknown os name"); return -1; } cur->osmask|=b; }
        } else if(c_eq(s,"arch")){ /* accepted for template compatibility; WLU2 targets are all 32-bit */
        } else if(c_eq(s,"file")){ c_cpy(cur->file,arg,sizeof cur->file);
        } else if(c_eq(s,"sha256-before")||c_eq(s,"sha256-after")){
            unsigned char h[32]; if(!parse_sha(arg,h)){ seterr(err,errlen,lineno,"bad sha256"); return -1; }
            if(s[7]=='b'){ memcpy(cur->sha_before,h,32); cur->has_before=1; } else { memcpy(cur->sha_after,h,32); cur->has_after=1; }
        } else if(c_eq(s,"edit")){
            char *arrow=arg, *offs=arg, *sp; wlu_edit *e; unsigned long off=0; int a,b,ok=0;
            while(*arrow && !(arrow[0]=='-'&&arrow[1]=='>')) arrow++;
            if(!*arrow){ seterr(err,errlen,lineno,"edit needs '->'"); return -1; }
            *arrow=0; arrow+=2;
            sp=offs; while(*sp && !is_ws(*sp)) sp++; if(*sp) *sp++=0;
            if(cur->nedits>=WLU_MAX_EDITS){ seterr(err,errlen,lineno,"too many edits"); return -1; }
            e=&cur->e[cur->nedits];
            { const char *q=offs; while(*q){ int v=hexval(*q); if(v<0){ ok=0; break; } off=off*16+(unsigned long)v; ok=1; q++; } }
            if(!ok){ seterr(err,errlen,lineno,"bad offset"); return -1; }
            e->off=off; a=parse_hexbytes(sp,e->exp,32); b=parse_hexbytes(arrow,e->neu,32);
            if(a<=0||b<=0||a!=b){ seterr(err,errlen,lineno,"expected/new byte lists must be non-empty and equal length"); return -1; }
            e->len=a; cur->nedits++;
        } else if(c_eq(s,"end")){
            if(!cur->file[0]){ seterr(err,errlen,lineno,"patch has no file"); return -1; }
            if(!cur->nedits){ seterr(err,errlen,lineno,"patch has no edits"); return -1; }
            if(!cur->osmask) cur->osmask=OSM_ALL;
            if(!cur->has_before){ seterr(err,errlen,lineno,"sha256-before is mandatory"); return -1; }
            count++; cur=0;
        } else { seterr(err,errlen,lineno,"unknown directive"); return -1; }
    }
    if(cur){ seterr(err,errlen,0,"unterminated patch"); return -1; }
    return count;
}

/* ---------- apply ---------- */
static int edits_match(const wlu_patch *p, const unsigned char *buf, size_t len, int useNew){
    int i; for(i=0;i<p->nedits;i++){ const wlu_edit *e=&p->e[i];
        if((size_t)e->off+(size_t)e->len>len) return 0;
        if(memcmp(buf+e->off, useNew?e->neu:e->exp, (size_t)e->len)) return 0; }
    return 1;
}
int wlu_apply_buf(const wlu_patch *p, unsigned char *buf, size_t len){
    unsigned char h[32]; int i;
    if(edits_match(p,buf,len,1)) return WLU_ALREADY;
    wlu_sha256(buf,len,h);
    if(memcmp(h,p->sha_before,32)) return WLU_NOTAPPLICABLE;
    if(!edits_match(p,buf,len,0)) return WLU_NOTAPPLICABLE;
    for(i=0;i<p->nedits;i++) memcpy(buf+p->e[i].off,p->e[i].neu,(size_t)p->e[i].len);
    if(p->has_after){ wlu_sha256(buf,len,h); if(memcmp(h,p->sha_after,32)){ wlu_revert_buf(p,buf,len); return WLU_RESULT_BAD; } }
    return WLU_APPLIED;
}
int wlu_revert_buf(const wlu_patch *p, unsigned char *buf, size_t len){
    int i; for(i=0;i<p->nedits;i++) if((size_t)p->e[i].off+(size_t)p->e[i].len<=len) memcpy(buf+p->e[i].off,p->e[i].exp,(size_t)p->e[i].len);
    return 0;
}
