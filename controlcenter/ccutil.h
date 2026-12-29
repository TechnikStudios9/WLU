/* Portable helpers for WLU Control Center (unit-tested on the host). */
#ifndef WLUCC_UTIL_H
#define WLUCC_UTIL_H
#include <string.h>
#include <ctype.h>
static int cc_strnicmp(const char*a,const char*b,size_t n){ size_t i; for(i=0;i<n;i++){ int x=tolower((unsigned char)a[i]),y=tolower((unsigned char)b[i]); if(x!=y) return x-y; if(!x) return 0; } return 0; }
/* A feed URL is passed on a command line, so allow only plain http(s) URL characters (no quotes, spaces, ^ & | < > %). */
static int cc_url_ok(const char *u){
    size_t n=strlen(u),i;
    if(n<10||n>300) return 0;
    if(strncmp(u,"http://",7)&&strncmp(u,"https://",8)) return 0;
    for(i=0;i<n;i++){ unsigned char c=(unsigned char)u[i];
        if(!(isalnum(c)||strchr(":/._~-?=+",c))) return 0; }
    return 1;
}
/* Is this file name one of ours? kind 1 = WLU, 2 = WLU2. Returns 0 if not. */
static int cc_installer_kind(const char *name){
    size_t n=strlen(name); if(n<10||cc_strnicmp(name+n-4,".exe",4)) return 0;
    if(!cc_strnicmp(name,"WLU2-Setup-",11)) return 2;
    if(!cc_strnicmp(name,"WLU-Setup-",10)) return 1;
    return 0;
}
#endif
