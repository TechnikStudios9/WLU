#include "../src/patchcore2.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } }while(0)
int main(void){
    unsigned char h[32]; char hx[65], b[65], a[65], text[1024], err[128]; wlu_patch p[4]; int n,i;
    unsigned char file[64], orig[64], t[64];
    wlu_sha256((const unsigned char*)"abc",3,h); wlu_hex(h,32,hx);
    CHECK(!strcmp(hx,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    wlu_sha256((const unsigned char*)"",0,h); wlu_hex(h,32,hx);
    CHECK(!strcmp(hx,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    wlu_sha256((const unsigned char*)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",56,h); wlu_hex(h,32,hx);
    CHECK(!strcmp(hx,"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    for(i=0;i<64;i++) file[i]=(unsigned char)(i*3); memcpy(orig,file,64);
    wlu_sha256(file,64,h); wlu_hex(h,32,b); memcpy(t,file,64); t[10]=0xEB; t[11]=0x90; wlu_sha256(t,64,h); wlu_hex(h,32,a);
    snprintf(text,sizeof text,"# t\npatch T-1\ntitle test\nos 98se me 2000\nfile %%SYSDIR%%\\x.dll\nsha256-before %s\nsha256-after %s\nedit 0a %02x %02x -> eb 90\nend\n",b,a,orig[10],orig[11]);
    n=wlu_parse(text,p,4,err,sizeof err); if(n!=1) printf("parse err: %s\n",err);
    CHECK(n==1); CHECK(p[0].osmask==(OSM_98SE|OSM_ME|OSM_2000));
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_APPLIED); CHECK(file[10]==0xEB&&file[11]==0x90);
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_ALREADY);
    wlu_revert_buf(&p[0],file,64); CHECK(!memcmp(file,orig,64));
    file[30]^=1; CHECK(wlu_apply_buf(&p[0],file,64)==WLU_NOTAPPLICABLE); file[30]^=1;
    p[0].sha_after[0]^=1; CHECK(wlu_apply_buf(&p[0],file,64)==WLU_RESULT_BAD); CHECK(!memcmp(file,orig,64));
    CHECK(wlu_parse("patch X\nfile a\nedit 0 00 -> 01\nend\n",p,4,err,sizeof err)==-1);
    CHECK(wlu_parse("bogus\n",p,4,err,sizeof err)==-1); CHECK(strstr(err,"line 1")!=0);
    CHECK(wlu_parse("patch Y\nos xp\nend\n",p,4,err,sizeof err)==-1);          /* XP belongs to WLU, not WLU2 */
    /* version mapping: platform, major, minor, build */
    CHECK(wlu2_os_from_version(1,4,0,950)==OSM_95);  CHECK(wlu2_os_from_version(1,4,0,0x04000457)==OSM_95);
    CHECK(wlu2_os_from_version(1,4,10,1998)==OSM_98); CHECK(wlu2_os_from_version(1,4,10,0x040A07CE)==OSM_98); /* hi word = 4.10 */
    CHECK(wlu2_os_from_version(1,4,10,2222)==OSM_98SE); CHECK(wlu2_os_from_version(1,4,90,3000)==OSM_ME);
    CHECK(wlu2_os_from_version(2,4,0,1381)==OSM_NT4); CHECK(wlu2_os_from_version(2,5,0,2195)==OSM_2000);
    CHECK(wlu2_os_from_version(2,5,1,2600)==0);       /* XP is WLU's job */
    CHECK(wlu2_os_from_version(0,3,10,0)==0);         /* Win32s */
    CHECK(wlu2_os_from_version(2,3,51,1057)==0);      /* NT 3.51 not supported */
    printf(fails?"%d FAILED\n":"all tests passed\n",fails); return fails!=0;
}
