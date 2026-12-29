#include "sigverify.h"
#include "monocypher-ed25519.h"
#include "pubkey.h"   /* generated: const unsigned char WLU_PUBKEY[32] */
#include <ctype.h>
static int hv(int c){ if(c>='0'&&c<='9')return c-'0'; c=tolower(c); if(c>='a'&&c<='f')return c-'a'+10; return -1; }
int wlu_verify_with_key(const unsigned char *msg, size_t len, const char *s, size_t sl, const unsigned char pub[32]){
    unsigned char sig[64]; size_t i;
    if(sl<128) return 0;
    for(i=0;i<64;i++){ int a=hv(s[i*2]), b=hv(s[i*2+1]); if(a<0||b<0) return 0; sig[i]=(unsigned char)(a*16+b); }
    for(i=128;i<sl;i++) if(!isspace((unsigned char)s[i])) return 0;
    return crypto_ed25519_check(sig,pub,msg,len)==0;
}
int wlu_verify_signature(const unsigned char *msg, size_t len, const char *s, size_t sl){
    return wlu_verify_with_key(msg,len,s,sl,WLU_PUBKEY);
}
