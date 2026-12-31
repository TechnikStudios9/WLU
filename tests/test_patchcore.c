#include "../src/patchcore.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } }while(0)
int main(void){
    unsigned char h[32]; char hx[65];
    wlu_sha256((const unsigned char*)"abc",3,h); wlu_hex(h,32,hx);
    CHECK(!strcmp(hx,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    wlu_sha256((const unsigned char*)"",0,h); wlu_hex(h,32,hx);
    CHECK(!strcmp(hx,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    { /* 56-byte message exercises the two-block padding path */
      wlu_sha256((const unsigned char*)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",56,h); wlu_hex(h,32,hx);
      CHECK(!strcmp(hx,"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")); }

    unsigned char file[64]; int i; for(i=0;i<64;i++) file[i]=(unsigned char)(i*3);
    unsigned char orig[64]; memcpy(orig,file,64);
    char b[65], a[65]; unsigned char t[64];
    wlu_sha256(file,64,h); wlu_hex(h,32,b);
    memcpy(t,file,64); t[10]=0xEB; t[11]=0x90; wlu_sha256(t,64,h); wlu_hex(h,32,a);
    char text[1024];
    snprintf(text,sizeof text,"# t\npatch T-1\ntitle test\nos 7 8.1\narch x64\nfile %%SystemRoot%%\\x.dll\nsha256-before %s\nsha256-after %s\nedit 0a %02x %02x -> eb 90\nend\n",
        b,a,orig[10],orig[11]);
    wlu_patch p[4]; char err[128]; int n=wlu_parse(text,p,4,err,sizeof err);
    if(n!=1) printf("parse err: %s\n",err);
    CHECK(n==1); CHECK(p[0].osmask==(OSM_W7|OSM_W81)); CHECK(p[0].arch==2);
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_APPLIED); CHECK(file[10]==0xEB&&file[11]==0x90);
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_ALREADY);
    wlu_revert_buf(&p[0],file,64); CHECK(!memcmp(file,orig,64));
    file[30]^=1;                                   /* different build of the file */
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_NOTAPPLICABLE); file[30]^=1;
    p[0].sha_after[0]^=1;                          /* wrong expected result hash -> must revert */
    CHECK(wlu_apply_buf(&p[0],file,64)==WLU_RESULT_BAD); CHECK(!memcmp(file,orig,64));
    { char t2[512]; snprintf(t2,sizeof t2,"patch W\nos 11-22h2 11-23h2\nfile a\nsha256-before %s\nedit 0 00 -> 01\nend\n",b);
      CHECK(wlu_parse(t2,p,4,err,sizeof err)==1); CHECK(p[0].osmask==(OSM_W11_22H2|OSM_W11_23H2)); }
    CHECK(wlu_parse("patch X\nfile a\nedit 0 00 -> 01\nend\n",p,4,err,sizeof err)==-1); /* missing sha */
    CHECK(wlu_parse("bogus\n",p,4,err,sizeof err)==-1);
    CHECK(wlu_os_from_version(5,1,2600)==OSM_XP); CHECK(wlu_os_from_version(5,2,3790)==OSM_XP);
    CHECK(wlu_os_from_version(6,0,6002)==OSM_VISTA); CHECK(wlu_os_from_version(6,1,7601)==OSM_W7);
    CHECK(wlu_os_from_version(6,2,9200)==OSM_W8); CHECK(wlu_os_from_version(6,3,9600)==OSM_W81);
    CHECK(wlu_os_from_version(10,0,10240)==OSM_W10_1507); CHECK(wlu_os_from_version(10,0,19044)==OSM_W10_21H2);
    CHECK(wlu_os_from_version(10,0,19045)==0);      /* Windows 10 22H2 is NOT covered */
    CHECK(wlu_os_from_version(10,0,22000)==OSM_W11_21H2); CHECK(wlu_os_from_version(10,0,22631)==OSM_W11_23H2);
    CHECK(wlu_os_from_version(10,0,26100)==OSM_W11_24H2);
    CHECK(wlu_os_from_version(10,0,26200)==0);      /* Windows 11 25H2 is NOT covered */
    CHECK(wlu_os_from_version(6,4,0)==0); CHECK(wlu_os_from_version(10,0,19042)==OSM_W10_20H2);
    /* Windows Server bits */
    CHECK(wlu_server_from_version(5,2,3790,0)==OSM_S2003); CHECK(wlu_server_from_version(5,2,3790,1)==OSM_S2003R2);
    CHECK(wlu_server_from_version(6,0,6002,0)==OSM_S2008); CHECK(wlu_server_from_version(6,1,7601,0)==OSM_S2008R2);
    CHECK(wlu_server_from_version(6,2,9200,0)==OSM_S2012); CHECK(wlu_server_from_version(6,3,9600,0)==OSM_S2012R2);
    CHECK(wlu_server_from_version(10,0,14393,0)==OSM_S2016); CHECK(wlu_server_from_version(10,0,17763,0)==OSM_S2019);
    CHECK(wlu_server_from_version(10,0,20348,0)==0); CHECK(wlu_server_from_version(10,0,26100,0)==0); CHECK(wlu_server_from_version(5,1,2600,0)==0);
    CHECK(wlu_family(OSM_S2008R2)==OSM_W7 && wlu_family(OSM_S2003)==OSM_XP && wlu_family(OSM_W7)==0);
    CHECK((OSM_CLIENT_ALL|OSM_SERVER_ALL)==OSM_ALL && (OSM_CLIENT_ALL&OSM_SERVER_ALL)==0);
    { wlu_patch ps[2]; char er[100]; int n=wlu_parse("patch S-1\ntitle t\nos 2008r2 2012\narch x64\nfile x\nsha256-before 0000000000000000000000000000000000000000000000000000000000000000\nedit 0 00 -> 01\nend\n",ps,2,er,sizeof er);
      CHECK(n==1); CHECK(ps[0].osmask==(OSM_S2008R2|OSM_S2012)); }
    CHECK(!wlu_server_arch_ok(OSM_S2003,0) && !wlu_server_arch_ok(OSM_S2008,0) && !wlu_server_arch_ok(OSM_S2019,0));
    CHECK(wlu_server_arch_ok(OSM_S2008R2,1) && wlu_server_arch_ok(OSM_S2003,1) && wlu_server_arch_ok(OSM_XP,0) && wlu_server_arch_ok(OSM_W7,0));
    printf(fails?"%d FAILED\n":"all tests passed\n",fails); return fails!=0;
}
