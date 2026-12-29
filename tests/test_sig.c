#include "../src/sigverify.h"
#include "sig_vector.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } }while(0)
int main(void){
    unsigned char m[sizeof V_MSG]; size_t n=sizeof V_MSG-1, sl=strlen(V_SIG); char sig[200];
    memcpy(m,V_MSG,sizeof V_MSG);
    CHECK(wlu_verify_with_key(m,n,V_SIG,sl,V_PUB));                 /* valid, signed by another implementation */
    m[5]^=1; CHECK(!wlu_verify_with_key(m,n,V_SIG,sl,V_PUB)); m[5]^=1;     /* tampered patch */
    strcpy(sig,V_SIG); sig[3]=(sig[3]=='0')?'1':'0'; CHECK(!wlu_verify_with_key(m,n,sig,strlen(sig),V_PUB)); /* tampered sig */
    CHECK(!wlu_verify_with_key(m,n,"",0,V_PUB));                    /* missing sig */
    CHECK(!wlu_verify_with_key(m,n,"zz",2,V_PUB));
    CHECK(!wlu_verify_signature(m,n,V_SIG,sl));                     /* signed by a different key than the shipped one */
    printf(fails?"%d FAILED\n":"signature tests passed\n",fails); return fails!=0;
}
