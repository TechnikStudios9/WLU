/* Minimal libc replacements. WLU2 is linked with -nostdlib so it runs on a clean Windows 95 (no msvcrt.dll). */
#ifndef WLU2_MINI_H
#define WLU2_MINI_H
#include <stddef.h>
static int m_len(const char *s){ int n=0; while(s[n]) n++; return n; }
static int m_cmp(const char *a,const char *b){ while(*a && *a==*b){ a++; b++; } return (unsigned char)*a-(unsigned char)*b; }
static int m_ncmp(const char *a,const char *b,int n){ while(n>0 && *a && *a==*b){ a++; b++; n--; } return n?((unsigned char)*a-(unsigned char)*b):0; }
static char m_lower(char c){ return (c>='A'&&c<='Z')?(char)(c+32):c; }
static int m_icmp(const char *a,const char *b){ while(*a && m_lower(*a)==m_lower(*b)){ a++; b++; } return m_lower(*a)-m_lower(*b); }
static void m_cpy(char *d,const char *s,int max){ int i=0; while(s[i] && i<max-1){ d[i]=s[i]; i++; } d[i]=0; }
static void m_cat(char *d,const char *s,int max){ int n=m_len(d); m_cpy(d+n,s,max-n); }
static char *m_chr(const char *s,int c){ for(;*s;s++) if(*s==c) return (char*)s; return 0; }
static char *m_rchr(const char *s,int c){ const char *r=0; for(;*s;s++) if(*s==c) r=s; return (char*)r; }
static char *m_str(const char *h,const char *n){ int l=m_len(n),i; if(!l) return (char*)h; for(i=0;h[i];i++) if(!m_ncmp(h+i,n,l)) return (char*)(h+i); return 0; }
static int m_atoi(const char *s){ int v=0; while(*s>='0'&&*s<='9') v=v*10+(*s++-'0'); return v; }
#endif
