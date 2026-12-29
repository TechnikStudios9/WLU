#include <stdio.h>
#include <assert.h>
#include "ccutil.h"
int main(void){
 assert(cc_url_ok("http://example.com/wlu-feed")); assert(cc_url_ok("https://a.b/c_d-e.f?x=1"));
 assert(!cc_url_ok("ftp://example.com/x")); assert(!cc_url_ok("http://a.b/\" & calc.exe")); assert(!cc_url_ok("http://a.b/x y"));
 assert(!cc_url_ok("http://a.b/%00")); assert(!cc_url_ok("http://a.b/x|y")); assert(!cc_url_ok("http://"));
 assert(cc_installer_kind("WLU-Setup-win8.exe")==1); assert(cc_installer_kind("wlu2-setup-win95.EXE")==2);
 assert(cc_installer_kind("notepad.exe")==0); assert(cc_installer_kind("WLU-Setup-win8.zip")==0);
 puts("control center tests passed"); return 0; }
