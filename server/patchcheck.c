/* patchcheck <patch.wlp> <original.bin> <patched.bin>
 * The server's test gate, built on the SAME engine the Windows installers use (src/patchcore.c).
 * Checks: parses; refuses a different build; applies to the original and gives exactly <patched>;
 * sha256-after matches; second apply reports "already applied"; revert restores the original bit for bit. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "patchcore.h"
static unsigned char *rd(const char *p, size_t *n){ FILE *f=fopen(p,"rb"); if(!f) return NULL; fseek(f,0,SEEK_END); *n=ftell(f); rewind(f);
    unsigned char *b=malloc(*n?*n:1); if(fread(b,1,*n,f)!=*n){ fclose(f); free(b); return NULL; } fclose(f); return b; }
#define FAIL(...) do{ printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); return 1; }while(0)
int main(int c, char **v){
    size_t pl,ol,dl; char err[200]; wlu_patch ps[WLU_MAX_PATCHES]; int n,r;
    if(c!=4){ puts("usage: patchcheck patch.wlp original.bin patched.bin"); return 2; }
    char *t=(char*)rd(v[1],&pl); unsigned char *o=rd(v[2],&ol), *d=rd(v[3],&dl); if(!t||!o||!d) FAIL("cannot read inputs");
    t=realloc(t,pl+1); t[pl]=0;
    n=wlu_parse(t,ps,WLU_MAX_PATCHES,err,sizeof err); if(n!=1) FAIL("parse: %s (%d patches)",err,n);
    if(ol!=dl) FAIL("original and patched differ in length");
    { unsigned char *w=malloc(ol); memcpy(w,o,ol); w[ol-1]^=1; r=wlu_apply_buf(&ps[0],w,ol); if(r!=WLU_NOTAPPLICABLE) FAIL("patch must refuse a file that is a different build (got %d)",r); free(w); }
    unsigned char *w=malloc(ol); memcpy(w,o,ol);
    r=wlu_apply_buf(&ps[0],w,ol); if(r!=WLU_APPLIED) FAIL("apply to original returned %d",r);
    if(memcmp(w,d,ol)) FAIL("result differs from the patched file");
    r=wlu_apply_buf(&ps[0],w,ol); if(r!=WLU_ALREADY) FAIL("second apply returned %d, expected already-applied",r);
    r=wlu_revert_buf(&ps[0],w,ol); if(r!=WLU_APPLIED&&r!=0) FAIL("revert returned %d",r);
    if(memcmp(w,o,ol)) FAIL("revert did not restore the original");
    printf("PASS: %s (%d edit(s)) applies, matches, is idempotent and reverts cleanly\n",ps[0].id,ps[0].nedits); return 0; }
