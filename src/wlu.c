/*
 * WLU - Windows Legacy Update micropatcher.
 * One source, built once per target OS (see Makefile). Each build refuses to run on any other OS.
 *
 *   wlu install            copy to %ProgramFiles%\WLU, register uninstaller, apply everything
 *   wlu apply              (re)apply hardening + micropatches
 *   wlu status             show what is applied
 *   wlu updates [dir]      install official Microsoft hotfixes listed in <dir>\manifest.txt
 *   wlu uninstall          revert hardening + patched files, remove WLU
 *   wlu hash <file>        SHA-256 of a file
 * options: --yes  --strict  --without <id>  (repeatable)
 */
#define _WIN32_WINNT 0x0501
#define WINVER 0x0501
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "patchcore.h"
#include "sigverify.h"
#include "wlufeat.h"
#include "wluedition.h"
#include "wuupdate.h"
#include <winhttp.h>

#ifndef WLU_TARGET_MASK
#define WLU_TARGET_MASK OSM_W7
#define WLU_TARGET_NAME "Windows 7"
#define WLU_TARGET_ID   "win7"
#endif
#define WLU_VERSION "1.0.0"

/* ---------- state ---------- */
static int is_revoked(const char *id);
static int g_system, g_is64, g_yes, g_strict, g_allow_unsigned, g_force, g_ignore_warn;
static unsigned g_minor, g_build, g_spmajor; static int g_prodtype;
static char g_media[MAX_PATH], g_stepid[48];
static unsigned g_osmask, g_effmask;
static char g_without[32][32]; static int g_nwithout;
static FILE *g_log;
static char g_instdir[MAX_PATH];

static void say(const char *fmt, ...){
    char buf[1024]; va_list ap; va_start(ap,fmt); vsnprintf(buf,sizeof buf,fmt,ap); va_end(ap);
    fputs(buf,stdout); fputc('\n',stdout);
    if(g_log){ fputs(buf,g_log); fputc('\n',g_log); fflush(g_log); }
}

/* ---------- OS detection (RtlGetVersion is not subject to manifest-based version lies) ---------- */
typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOW *);
static unsigned detect_os(char *name, size_t n){
    OSVERSIONINFOEXW v; memset(&v,0,sizeof v); v.dwOSVersionInfoSize=sizeof v;
    RtlGetVersion_t f=(RtlGetVersion_t)GetProcAddress(GetModuleHandleA("ntdll.dll"),"RtlGetVersion");
    if(f) f((OSVERSIONINFOW *)&v); else GetVersionExW((OSVERSIONINFOW *)&v);
    snprintf(name,n,"%lu.%lu build %lu",v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber);
    g_minor=v.dwMinorVersion; g_build=v.dwBuildNumber; g_spmajor=v.wServicePackMajor; g_prodtype=v.wProductType;
    if(v.wProductType!=1){ /* not a workstation: Windows Server, which has its own installers */
        unsigned sv=wlu_server_from_version(v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber,GetSystemMetrics(89)!=0);
        return sv; }
    return wlu_os_from_version(v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber);
}
static int detect_wow64(void){
    typedef BOOL (WINAPI *F)(HANDLE,PBOOL); BOOL r=FALSE;
    F f=(F)GetProcAddress(GetModuleHandleA("kernel32.dll"),"IsWow64Process");
    if(f) f(GetCurrentProcess(),&r); return r?1:0;
}
typedef BOOL (WINAPI *Wow64Disable_t)(PVOID*); typedef BOOL (WINAPI *Wow64Revert_t)(PVOID);
static PVOID g_wowtok;
static void fsredir_off(void){ Wow64Disable_t f=(Wow64Disable_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"Wow64DisableWow64FsRedirection"); if(f&&g_is64) f(&g_wowtok); }
static void fsredir_on(void){ Wow64Revert_t f=(Wow64Revert_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"Wow64RevertWow64FsRedirection"); if(f&&g_is64) f(g_wowtok); }


static REGSAM view_flag(int view){ if(!g_is64) return 0; return view? KEY_WOW64_32KEY : KEY_WOW64_64KEY; }
/* ---------- edition gate: Windows 10/11 installers only touch client editions Microsoft has stopped servicing ---------- */
#define OSM_MODERN (OSM_CLIENT_ALL & ~(OSM_XP|OSM_VISTA|OSM_W7|OSM_W8|OSM_W81))
static int read_cv_string(const char *name, char *out, DWORD n){
    HKEY k; DWORD t=0; int ok=0; out[0]=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){
        DWORD sz=n-1; ok=RegQueryValueExA(k,name,NULL,&t,(LPBYTE)out,&sz)==ERROR_SUCCESS&&t==REG_SZ; if(ok) out[sz]=0; else out[0]=0; RegCloseKey(k); }
    return ok;
}
static const char *edition_block_reason(char *desc, size_t n){
    char eid[64], pname[128], itype[32];
    read_cv_string("EditionID",eid,sizeof eid); read_cv_string("ProductName",pname,sizeof pname); read_cv_string("InstallationType",itype,sizeof itype);
    snprintf(desc,n,"%s (EditionID '%s')",pname[0]?pname:"unknown product",eid);
    return wlu_edition_blocked(eid,pname,itype,g_prodtype);
}

/* ---------- hardening table ---------- */
#define TW_STRICT 1   /* only with --strict (may break legacy interoperability) */
#define TW_BOTH   2   /* also write the 32-bit registry view on 64-bit Windows   */
typedef struct { const char *id, *desc; unsigned os; unsigned flags; const char *key, *val; DWORD data; } tweak;

#define SCH "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\"
#define NOTXP (OSM_ALL & ~OSM_XP)
static const tweak TW[] = {
 {"autorun",   "Disable AutoRun/AutoPlay on all drive types", OSM_ALL, 0, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoDriveTypeAutoRun",255},
 {"anon",      "Restrict anonymous enumeration of accounts/shares", OSM_ALL, 0, "SYSTEM\\CurrentControlSet\\Control\\Lsa","restrictanonymous",1},
 {"nolmhash",  "Do not store LM password hashes", OSM_ALL, 0, "SYSTEM\\CurrentControlSet\\Control\\Lsa","NoLMHash",1},
 {"remoteassist","Disable solicited Remote Assistance", OSM_ALL, 0, "SYSTEM\\CurrentControlSet\\Control\\Remote Assistance","fAllowToGetHelp",0},
 {"ssl2c",     "Disable SSL 2.0 (client)", OSM_ALL, 0, SCH "SSL 2.0\\Client","Enabled",0},
 {"ssl2s",     "Disable SSL 2.0 (server)", OSM_ALL, 0, SCH "SSL 2.0\\Server","Enabled",0},
 /* IE6 on XP negotiates SSL3 by default, so SSL 3.0 is only disabled on XP with --strict */
 {"ssl3c",     "Disable SSL 3.0 (client, POODLE)", NOTXP, 0, SCH "SSL 3.0\\Client","Enabled",0},
 {"ssl3s",     "Disable SSL 3.0 (server, POODLE)", NOTXP, 0, SCH "SSL 3.0\\Server","Enabled",0},
 {"ssl3c-xp",  "Disable SSL 3.0 (client) - may break IE6 HTTPS", OSM_XP, TW_STRICT, SCH "SSL 3.0\\Client","Enabled",0},
 {"ssl3s-xp",  "Disable SSL 3.0 (server)", OSM_XP, 0, SCH "SSL 3.0\\Server","Enabled",0},
 {"smb1",      "Disable SMBv1 server (EternalBlue class); XP/2003 clients lose file-sharing access", NOTXP, 0, "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters","SMB1",0},
 {"llmnr",     "Disable LLMNR name poisoning surface", NOTXP, 0, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient","EnableMulticast",0},
 {"rdp-nla",   "Require Network Level Authentication for RDP (BlueKeep class)", NOTXP, 0, "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp","UserAuthentication",1},
 {"msgr",      "Disable Messenger service (net send spam)", OSM_XP, 0, "SYSTEM\\CurrentControlSet\\Services\\Messenger","Start",4},
 {"remotereg", "Disable Remote Registry service", OSM_XP, 0, "SYSTEM\\CurrentControlSet\\Services\\RemoteRegistry","Start",4},
 {"ntlmv2",    "Send NTLMv2 only (LmCompatibilityLevel=3)", OSM_XP|OSM_VISTA, TW_STRICT, "SYSTEM\\CurrentControlSet\\Control\\Lsa","LmCompatibilityLevel",3},
 /* Windows 7 only: TLS 1.1/1.2 are present but off by default. */
 {"tls11c",    "Enable TLS 1.1 client", OSM_W7, 0, SCH "TLS 1.1\\Client","DisabledByDefault",0},
 {"tls11c2",   "Enable TLS 1.1 client", OSM_W7, 0, SCH "TLS 1.1\\Client","Enabled",1},
 {"tls12c",    "Enable TLS 1.2 client", OSM_W7, 0, SCH "TLS 1.2\\Client","DisabledByDefault",0},
 {"tls12c2",   "Enable TLS 1.2 client", OSM_W7, 0, SCH "TLS 1.2\\Client","Enabled",1},
 /* needs KB3140245 installed (see `wlu updates`); harmless without it */
 {"winhttp",   "WinHTTP default protocols TLS1.1+1.2 (needs KB3140245)", OSM_W7, TW_BOTH, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp","DefaultSecureProtocols",0xA00},
 {"net4tls",   ".NET 4.x: use strong crypto / OS TLS defaults", OSM_W7|OSM_W8|OSM_W81, TW_BOTH, "SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319","SchUseStrongCrypto",1},
 {"net4tls2",  ".NET 4.x: system default TLS versions", OSM_W7|OSM_W8|OSM_W81, TW_BOTH, "SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319","SystemDefaultTlsVersions",1},
 {"net2tls",   ".NET 2.0/3.5: strong crypto", OSM_W7|OSM_W8|OSM_W81, TW_BOTH, "SOFTWARE\\Microsoft\\.NETFramework\\v2.0.50727","SchUseStrongCrypto",1},
 {"net2tls2",  ".NET 2.0/3.5: system default TLS versions", OSM_W7|OSM_W8|OSM_W81, TW_BOTH, "SOFTWARE\\Microsoft\\.NETFramework\\v2.0.50727","SystemDefaultTlsVersions",1},
};
#define NTW ((int)(sizeof TW/sizeof TW[0]))

static int excluded(const char *id){ int i; for(i=0;i<g_nwithout;i++) if(!strcmp(g_without[i],id)) return 1; return 0; }
static int tweak_active(const tweak *t){
    if(!(t->os & g_effmask)) return 0; if((t->flags&TW_STRICT)&&!g_strict) return 0; return !excluded(t->id);
}
static int open_backup(HKEY *k){
    return RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Backup",0,NULL,0,KEY_READ|KEY_WRITE|view_flag(0),NULL,k,NULL)==ERROR_SUCCESS;
}
static int apply_tweak(int idx, int view){
    const tweak *t=&TW[idx]; HKEY k,bk; DWORD type,sz=4,old=0; unsigned char rec[8]; char name[32];
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,t->key,0,NULL,0,KEY_READ|KEY_WRITE|view_flag(view),NULL,&k,NULL)!=ERROR_SUCCESS) return 0;
    int had = RegQueryValueExA(k,t->val,NULL,&type,(LPBYTE)&old,&sz)==ERROR_SUCCESS && type==REG_DWORD;
    if(open_backup(&bk)){
        snprintf(name,sizeof name,"t%dv%d",idx,view); DWORD rs=8;
        if(RegQueryValueExA(bk,name,NULL,NULL,rec,&rs)!=ERROR_SUCCESS){ /* first time only */
            DWORD h=had; memcpy(rec,&h,4); memcpy(rec+4,&old,4); RegSetValueExA(bk,name,0,REG_BINARY,rec,8); }
        RegCloseKey(bk);
    }
    LONG r=RegSetValueExA(k,t->val,0,REG_DWORD,(const BYTE*)&t->data,4); RegCloseKey(k);
    return r==ERROR_SUCCESS;
}
static void restore_tweaks(void){
    HKEY bk; int i,v;
    if(!open_backup(&bk)) return;
    for(i=0;i<NTW;i++) for(v=0;v<2;v++){
        char name[32]; unsigned char rec[8]; DWORD rs=8; snprintf(name,sizeof name,"t%dv%d",i,v);
        if(RegQueryValueExA(bk,name,NULL,NULL,rec,&rs)!=ERROR_SUCCESS) continue;
        HKEY k; if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,TW[i].key,0,KEY_WRITE|view_flag(v),&k)==ERROR_SUCCESS){
            DWORD had,old; memcpy(&had,rec,4); memcpy(&old,rec+4,4);
            if(had) RegSetValueExA(k,TW[i].val,0,REG_DWORD,(const BYTE*)&old,4); else RegDeleteValueA(k,TW[i].val);
            RegCloseKey(k); say("  restored %s", TW[i].id);
        }
    }
    RegCloseKey(bk);
}
static int cmd_hardening(void){
    int i,ok=0,bad=0;
    say("Applying hardening for %s:", WLU_TARGET_NAME);
    for(i=0;i<NTW;i++){ if(!tweak_active(&TW[i])) continue;
        int views = (g_is64 && (TW[i].flags&TW_BOTH)) ? 2 : 1, v, good=1;
        for(v=0;v<views;v++) if(!apply_tweak(i,v)) good=0;
        say("  [%s] %-12s %s", good?" ok ":"FAIL", TW[i].id, TW[i].desc); good?ok++:bad++; }
    say("Hardening: %d applied, %d failed.", ok, bad);
    return bad==0;
}

/* ---------- file helpers ---------- */
static unsigned char *read_file(const char *path, size_t *len){
    HANDLE h=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,0,NULL);
    if(h==INVALID_HANDLE_VALUE) return NULL;
    DWORD sz=GetFileSize(h,NULL), got=0; unsigned char *b=(unsigned char*)malloc(sz?sz:1);
    if(!b||sz==INVALID_FILE_SIZE||!ReadFile(h,b,sz,&got,NULL)||got!=sz){ free(b); CloseHandle(h); return NULL; }
    CloseHandle(h); *len=sz; return b;
}
static int write_file(const char *path, const unsigned char *b, size_t len){
    HANDLE h=CreateFileA(path,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL); DWORD w=0;
    if(h==INVALID_HANDLE_VALUE) return 0;
    int ok=WriteFile(h,b,(DWORD)len,&w,NULL)&&w==len; ok = FlushFileBuffers(h) && ok; CloseHandle(h);
    if(!ok) DeleteFileA(path); return ok;
}
static void mkdirs(const char *path){
    char tmp[MAX_PATH]; size_t i; strncpy(tmp,path,MAX_PATH-1); tmp[MAX_PATH-1]=0;
    for(i=3;tmp[i];i++) if(tmp[i]=='\\'){ tmp[i]=0; CreateDirectoryA(tmp,NULL); tmp[i]='\\'; }
    CreateDirectoryA(tmp,NULL);
}
static int enable_priv(const char *name){
    HANDLE tok; TOKEN_PRIVILEGES tp; if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&tok)) return 0;
    tp.PrivilegeCount=1; tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    if(!LookupPrivilegeValueA(NULL,name,&tp.Privileges[0].Luid)){ CloseHandle(tok); return 0; }
    AdjustTokenPrivileges(tok,FALSE,&tp,0,NULL,NULL); int ok=GetLastError()==ERROR_SUCCESS; CloseHandle(tok); return ok;
}
/* system files are owned by TrustedInstaller: take ownership, then grant Administrators full control */
static int take_file(const char *path){
    PSID admins=NULL; PACL oldAcl=NULL,newAcl=NULL; PSECURITY_DESCRIPTOR sd=NULL; int ok=0; EXPLICIT_ACCESSA ea;
    enable_priv("SeTakeOwnershipPrivilege"); enable_priv("SeRestorePrivilege");
    if(!ConvertStringSidToSidA("S-1-5-32-544",&admins)) return 0;
    if(SetNamedSecurityInfoA((LPSTR)path,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,admins,NULL,NULL,NULL)!=ERROR_SUCCESS) goto out;
    if(GetNamedSecurityInfoA((LPSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&oldAcl,NULL,&sd)!=ERROR_SUCCESS) goto out;
    memset(&ea,0,sizeof ea); ea.grfAccessPermissions=GENERIC_ALL; ea.grfAccessMode=GRANT_ACCESS; ea.grfInheritance=NO_INHERITANCE;
    BuildTrusteeWithSidA(&ea.Trustee,admins);
    if(SetEntriesInAclA(1,&ea,oldAcl,&newAcl)!=ERROR_SUCCESS) goto out;
    ok = SetNamedSecurityInfoA((LPSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,newAcl,NULL)==ERROR_SUCCESS;
out: if(newAcl) LocalFree(newAcl); if(sd) LocalFree(sd); if(admins) LocalFree(admins); return ok;
}
static const char *base_name(const char *p){ const char *s=strrchr(p,'\\'); return s?s+1:p; }

/* Replace `path` with `data`. The old image is renamed aside (allowed even while loaded), never overwritten in place. */
static int replace_file(const char *path, const unsigned char *data, size_t len){
    char aside[MAX_PATH+16]; snprintf(aside,sizeof aside,"%s.wlu-old",path);
    if(!take_file(path)) return 0;
    SetFileAttributesA(aside,FILE_ATTRIBUTE_NORMAL); DeleteFileA(aside);
    if(!MoveFileA(path,aside)) return 0;
    if(!write_file(path,data,len)){ MoveFileA(aside,path); return 0; }
    return 1;
}
static void record_patch(const char *key, const char *path, const char *backup){
    HKEY k; char v[2*MAX_PATH+2]; snprintf(v,sizeof v,"%s|%s",path,backup);
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Patches",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)==ERROR_SUCCESS){
        RegSetValueExA(k,key,0,REG_SZ,(const BYTE*)v,(DWORD)strlen(v)+1); RegCloseKey(k); }
}
static int patch_one_file(const wlu_patch *p, const char *path, const char *tag){
    size_t len; unsigned char *buf=read_file(path,&len); if(!buf){ say("  [skip] %s: %s not present",p->id,path); return 0; }
    unsigned char *orig=(unsigned char*)malloc(len); memcpy(orig,buf,len);
    int r=wlu_apply_buf(p,buf,len), rc=0;
    if(r==WLU_ALREADY) say("  [done] %s already applied to %s",p->id,path);
    else if(r==WLU_NOTAPPLICABLE) say("  [skip] %s: %s is a different build than this patch targets",p->id,path);
    else if(r==WLU_RESULT_BAD) say("  [FAIL] %s: result hash mismatch, nothing written",p->id);
    else {
        char bdir[MAX_PATH],bfile[MAX_PATH]; snprintf(bdir,sizeof bdir,"%s\\backup\\%s",g_instdir,p->id); mkdirs(bdir);
        snprintf(bfile,sizeof bfile,"%s\\%s%s",bdir,tag,base_name(path)); DeleteFileA(bfile);
        if(!write_file(bfile,orig,len)) say("  [FAIL] %s: cannot write backup",p->id);
        else if(!replace_file(path,buf,len)) say("  [FAIL] %s: cannot replace %s (need Administrator)",p->id,path);
        else { char key[96]; snprintf(key,sizeof key,"%s%s",p->id,tag); record_patch(key,path,bfile);
               say("  [ OK ] %s patched %s - reboot to load it",p->id,path); rc=1; }
    }
    free(orig); free(buf); return rc;
}
static void load_patches(wlu_patch *out, int *n){
    char dirs[2][MAX_PATH], pat[MAX_PATH]; char self[MAX_PATH]; int d; *n=0;
    GetModuleFileNameA(NULL,self,MAX_PATH); char *s=strrchr(self,'\\'); if(s) *s=0;
    snprintf(dirs[0],MAX_PATH,"%s\\patches",self); snprintf(dirs[1],MAX_PATH,"%s\\patches",g_instdir);
    for(d=0;d<2;d++){
        WIN32_FIND_DATAA fd; snprintf(pat,sizeof pat,"%s\\*.wlp",dirs[d]); HANDLE h=FindFirstFileA(pat,&fd);
        if(h==INVALID_HANDLE_VALUE) continue;
        do{ char fp[MAX_PATH]; size_t l; snprintf(fp,sizeof fp,"%s\\%s",dirs[d],fd.cFileName);
            char *txt=(char*)read_file(fp,&l); if(!txt) continue;
            if(!g_allow_unsigned){
                char sp[MAX_PATH+8]; size_t sl; snprintf(sp,sizeof sp,"%s.sig",fp); char *sg=(char*)read_file(sp,&sl);
                int good = sg && wlu_verify_signature((unsigned char*)txt,l,sg,sl); free(sg);
                if(!good){ say("  [REJECT] %s: missing or invalid signature - not applied",fd.cFileName); free(txt); continue; } }
            char *z=(char*)realloc(txt,l+1); z[l]=0; char err[160];
            int c=wlu_parse(z,out+*n,WLU_MAX_PATCHES-*n,err,sizeof err);
            if(c<0) say("  [FAIL] %s: %s",fd.cFileName,err); else *n+=c; free(z);
        }while(FindNextFileA(h,&fd));
        FindClose(h); if(*n) return;   /* prefer the folder next to the exe, else the installed copy */
    }
}
static int cmd_patches(void){
    wlu_patch *ps=(wlu_patch*)calloc(WLU_MAX_PATCHES,sizeof *ps); int n,i,applied=0;
    load_patches(ps,&n); say("Micropatches: %d definition(s) loaded.",n);
    fsredir_off();
    for(i=0;i<n;i++){ wlu_patch *p=&ps[i];
        if(!(p->osmask&g_osmask)||(p->arch==1&&g_is64)||(p->arch==2&&!g_is64)||excluded(p->id)||is_revoked(p->id)) continue;
        char path[MAX_PATH]; ExpandEnvironmentStringsA(p->file,path,MAX_PATH);
        say("%s - %s",p->id,p->title);
        if(g_effmask&OSM_XP){            /* Windows File Protection would restore the file from dllcache */
            char cache[MAX_PATH]; ExpandEnvironmentStringsA("%SystemRoot%\\System32\\dllcache\\",cache,MAX_PATH);
            strncat(cache,base_name(path),MAX_PATH-strlen(cache)-1);
            if(GetFileAttributesA(cache)!=INVALID_FILE_ATTRIBUTES) applied+=patch_one_file(p,cache,"cache-");
        }
        applied+=patch_one_file(p,path,"");
    }
    fsredir_on(); free(ps); say("Micropatches: %d file(s) changed.",applied); return 1;
}
static void restore_patches(void){
    HKEY k; DWORD i=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Patches",0,KEY_READ|KEY_WRITE|view_flag(0),&k)!=ERROR_SUCCESS) return;
    fsredir_off();
    for(;;){ char name[96],val[2*MAX_PATH+2]; DWORD nl=sizeof name, vl=sizeof val, t;
        if(RegEnumValueA(k,i,name,&nl,NULL,&t,(LPBYTE)val,&vl)!=ERROR_SUCCESS) break;
        char *bar=strchr(val,'|'); if(!bar){ i++; continue; } *bar=0; const char *path=val,*bak=bar+1;
        size_t l; unsigned char *b=read_file(bak,&l);
        if(b && replace_file(path,b,l)){ say("  reverted %s",path); RegDeleteValueA(k,name); } else { say("  [FAIL] could not revert %s",path); i++; }
        free(b); }
    fsredir_on(); RegCloseKey(k);
}

/* ---------- official Microsoft hotfixes ---------- */
static int run_wait(char *cmd, DWORD *code){
    STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si,0,sizeof si); si.cb=sizeof si;
    if(!CreateProcessA(NULL,cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)) return 0;
    WaitForSingleObject(pi.hProcess,INFINITE); GetExitCodeProcess(pi.hProcess,code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return 1;
}
static int cmd_updates(const char *dir){
    char mf[MAX_PATH],self[MAX_PATH]; size_t l; int done=0,fail=0,reboot=0;
    if(!dir){ GetModuleFileNameA(NULL,self,MAX_PATH); char *s=strrchr(self,'\\'); if(s)*s=0;
        snprintf(mf,sizeof mf,"%s\\updates",self); dir=mf; }
    char path[MAX_PATH]; snprintf(path,sizeof path,"%s\\manifest.txt",dir);
    char *txt=(char*)read_file(path,&l); if(!txt){ say("No manifest at %s",path); return 0; }
    char *z=(char*)realloc(txt,l+1); z[l]=0; char *line;
    say("Installing Microsoft hotfixes from %s (arch %s)",dir,g_is64?"x64":"x86");
    fsredir_off();
    for(line=strtok(z,"\n");line;line=strtok(NULL,"\n")){
        char kb[32],file[200],sha[80]; char *c=line; while(*c==' ')c++; if(*c=='#'||*c=='\r'||!*c) continue;
        if(sscanf(c,"%31s %199s %79s",kb,file,sha)<2) continue; if(sscanf(c,"%*s %*s %79s",sha)<1) strcpy(sha,"-");
        char *a; while((a=strstr(file,"%ARCH%"))){ memmove(a+(g_is64?3:3),a+6,strlen(a+6)+1); memcpy(a,g_is64?"x64":"x86",3); }
        char fp[MAX_PATH]; snprintf(fp,sizeof fp,"%s\\%s",dir,file);
        size_t fl; unsigned char *fb=read_file(fp,&fl);
        if(!fb){ say("  [miss] %s: %s not found (download it from the Microsoft Update Catalog)",kb,file); continue; }
        if(strcmp(sha,"-")){ unsigned char h[32]; char hx[65]; wlu_sha256(fb,fl,h); wlu_hex(h,32,hx);
            if(_stricmp(hx,sha)){ say("  [FAIL] %s: SHA-256 mismatch, refusing to run it",kb); free(fb); fail++; continue; } }
        else say("  [warn] %s: no SHA-256 in manifest; relying on Microsoft's signature only",kb);
        free(fb);
        char cmd[2*MAX_PATH]; const char *ext=strrchr(file,'.'); DWORD code=0;
        if(ext&&!_stricmp(ext,".msu")) snprintf(cmd,sizeof cmd,"wusa.exe \"%s\" /quiet /norestart",fp);
        else snprintf(cmd,sizeof cmd,"\"%s\" /quiet /norestart",fp);
        say("  installing %s ...",kb);
        if(!run_wait(cmd,&code)){ say("  [FAIL] %s: cannot start installer",kb); fail++; }
        else if(code==0||code==3010){ say("  [ OK ] %s%s",kb,code==3010?" (reboot required)":""); done++; if(code==3010) reboot=1; }
        else if(code==2359302||code==0x240006||code==2359303){ say("  [done] %s already installed / not applicable",kb); }
        else { say("  [FAIL] %s exit code %lu (0x%lx)",kb,code,code); fail++; }
    }
    fsredir_on(); free(z);
    say("Hotfixes: %d installed, %d failed.%s",done,fail,reboot?" Reboot, then run again for the next batch.":"");
    return fail==0;
}


/* ---------- signed patch feed ---------- */
typedef void* (WINAPI *pOpen)(LPCWSTR,DWORD,LPCWSTR,LPCWSTR,DWORD);
typedef void* (WINAPI *pConnect)(void*,LPCWSTR,WORD,DWORD);
typedef void* (WINAPI *pOpenReq)(void*,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR*,DWORD);
typedef BOOL (WINAPI *pSend)(void*,LPCWSTR,DWORD,LPVOID,DWORD,DWORD,DWORD_PTR);
typedef BOOL (WINAPI *pRecv)(void*,LPVOID);
typedef BOOL (WINAPI *pQuery)(void*,DWORD,LPCWSTR,LPVOID,LPDWORD,LPDWORD);
typedef BOOL (WINAPI *pRead)(void*,LPVOID,DWORD,LPDWORD);
typedef BOOL (WINAPI *pClose)(void*);
#define MAX_FEED_FILE (1024*1024)
/* GET http(s)://host[:port]/path. Transport is NOT trusted: every patch is Ed25519-verified, so plain http is acceptable. */
static unsigned char *http_get(const char *url, size_t *outlen){
    static HMODULE m; static pOpen fo; static pConnect fc; static pOpenReq fr; static pSend fs; static pRecv fv; static pQuery fq; static pRead frd; static pClose fcl;
    if(!m){ m=LoadLibraryA("winhttp.dll"); if(!m) return NULL;
        fo=(pOpen)GetProcAddress(m,"WinHttpOpen"); fc=(pConnect)GetProcAddress(m,"WinHttpConnect"); fr=(pOpenReq)GetProcAddress(m,"WinHttpOpenRequest");
        fs=(pSend)GetProcAddress(m,"WinHttpSendRequest"); fv=(pRecv)GetProcAddress(m,"WinHttpReceiveResponse"); fq=(pQuery)GetProcAddress(m,"WinHttpQueryHeaders");
        frd=(pRead)GetProcAddress(m,"WinHttpReadData"); fcl=(pClose)GetProcAddress(m,"WinHttpCloseHandle"); }
    if(!fo||!fc||!fr||!fs||!fv||!fq||!frd||!fcl) return NULL;
    int secure; const char *p;
    if(!strncmp(url,"https://",8)){ secure=1; p=url+8; } else if(!strncmp(url,"http://",7)){ secure=0; p=url+7; } else return NULL;
    char host[256]; const char *slash=strchr(p,'/'); size_t hl=slash?(size_t)(slash-p):strlen(p); if(!hl||hl>=sizeof host) return NULL;
    memcpy(host,p,hl); host[hl]=0; WORD port=secure?443:80; char *colon=strchr(host,':'); if(colon){ *colon=0; port=(WORD)atoi(colon+1); }
    WCHAR wh[256], wp[1024]; MultiByteToWideChar(CP_UTF8,0,host,-1,wh,256); MultiByteToWideChar(CP_UTF8,0,slash?slash:"/",-1,wp,1024);
    unsigned char *buf=NULL; size_t n=0, cap=0; void *s=fo(L"WLU/1.0",0/*default proxy*/,NULL,NULL,0), *c=NULL, *r=NULL; int ok=0;
    if(!s) return NULL;
    c=fc(s,wh,port,0); if(c) r=fr(c,L"GET",wp,NULL,NULL,NULL,secure?0x00800000/*WINHTTP_FLAG_SECURE*/:0);
    if(r && fs(r,NULL,0,NULL,0,0,0) && fv(r,NULL)){
        DWORD st=0,sz=sizeof st; fq(r,19|0x20000000/*STATUS_CODE|FLAG_NUMBER*/,NULL,&st,&sz,NULL);
        if(st==200){ ok=1; for(;;){ unsigned char tmp[4096]; DWORD got=0; if(!frd(r,tmp,sizeof tmp,&got)){ ok=0; break; } if(!got) break;
            if(n+got>MAX_FEED_FILE){ ok=0; break; } if(n+got>cap){ cap=(n+got)*2; buf=(unsigned char*)realloc(buf,cap); }
            memcpy(buf+n,tmp,got); n+=got; } } }
    if(r) fcl(r); if(c) fcl(c); fcl(s);
    if(!ok){ free(buf); return NULL; } if(!buf) buf=(unsigned char*)malloc(1); *outlen=n; return buf;
}
static int safe_name(const char *n){
    size_t l=strlen(n),i; if(l<5||l>100||strcmp(n+l-4,".wlp")) return 0;
    for(i=0;i<l;i++){ char c=n[i]; if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_')) return 0; }
    return strstr(n,"..")==NULL;
}
static int get_feed_url(char *out,DWORD n){
    HKEY k; DWORD t; int ok=0; if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU",0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){
        ok=RegQueryValueExA(k,"FeedUrl",NULL,&t,(LPBYTE)out,&n)==ERROR_SUCCESS&&t==REG_SZ; RegCloseKey(k);} return ok; }
/* ---------- revocation: the server can pull a bad patch; clients verify the signed list, revert and block it ---------- */
static int id_ok(const char *id){ size_t n=strlen(id),i; if(!n||n>63) return 0; for(i=0;i<n;i++){ char c=id[i]; if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_')) return 0; } return 1; }
static int is_revoked(const char *id){
    HKEY k; DWORD t,n=8; char v[8]; int r=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Revoked",0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){ r=RegQueryValueExA(k,id,NULL,&t,(LPBYTE)v,&n)==ERROR_SUCCESS; RegCloseKey(k); }
    return r;
}
static void revoke_patch(const char *id, const char *why){
    HKEY k; DWORD i; char names[32][96]; int cnt=0,j,reverted=0,failed=0; size_t il=strlen(id);
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Patches",0,KEY_READ|KEY_WRITE|view_flag(0),&k)==ERROR_SUCCESS){
        fsredir_off();
        for(i=0;cnt<32;i++){ char name[96],val[2*MAX_PATH+2]; DWORD nl=sizeof name,vl=sizeof val,t;
            if(RegEnumValueA(k,i,name,&nl,NULL,&t,(LPBYTE)val,&vl)!=ERROR_SUCCESS) break;
            if(strncmp(name,id,il)==0 && (name[il]==0||!strcmp(name+il,"cache-"))) strcpy(names[cnt++],name); }
        for(j=0;j<cnt;j++){ char val[2*MAX_PATH+2]; DWORD vl=sizeof val,t; char *bar;
            if(RegQueryValueExA(k,names[j],NULL,&t,(LPBYTE)val,&vl)!=ERROR_SUCCESS) continue;
            bar=strchr(val,'|'); if(!bar) continue; *bar=0;
            { size_t l; unsigned char *b=read_file(bar+1,&l);
              if(b&&replace_file(val,b,l)){ RegDeleteValueA(k,names[j]); reverted++; } else failed++; free(b); } }
        fsredir_on(); RegCloseKey(k); }
    { char fp[MAX_PATH+16]; snprintf(fp,sizeof fp,"%s\\patches\\%s.wlp",g_instdir,id); DeleteFileA(fp); strcat(fp,".sig"); DeleteFileA(fp); }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Revoked",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)==ERROR_SUCCESS){ RegSetValueExA(k,id,0,REG_SZ,(const BYTE*)"1",2); RegCloseKey(k); }
    say("  [REVOKED] %s%s%s: %d file(s) reverted%s",id,why[0]?" - ":"",why,reverted,failed?" (some could not be reverted - reboot and run 'wlu apply' status check)":"");
}
static void process_revocations(const char *url){
    char u2[620]; size_t pl=0,sl=0; unsigned char *pb,*sb; HKEY k; DWORD last=0,n=4,t,serial=0; int have=0;
    snprintf(u2,sizeof u2,"%s/revoked.txt",url); pb=http_get(u2,&pl); if(!pb) return;       /* no list published: nothing to do */
    snprintf(u2,sizeof u2,"%s/revoked.txt.sig",url); sb=http_get(u2,&sl);
    if(!sb||!wlu_verify_signature(pb,pl,(char*)sb,sl)){ say("  [REJECT] revoked.txt: missing or BAD SIGNATURE - ignored"); free(pb); free(sb); return; }
    free(sb); { char *z=(char*)realloc(pb,pl+1); z[pl]=0; pb=(unsigned char*)z; }
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU",0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){ RegQueryValueExA(k,"RevokedSerial",NULL,&t,(LPBYTE)&last,&n); RegCloseKey(k); }
    { char *line; char *z=(char*)pb;
      for(line=strtok(z,"\r\n");line;line=strtok(NULL,"\r\n")){ if(!strncmp(line,"serial ",7)){ serial=(DWORD)strtoul(line+7,NULL,10); have=1; break; } } }
    if(!have){ say("  [REJECT] revoked.txt has no serial - ignored"); free(pb); return; }
    if(serial<last){ say("  [REJECT] revoked.txt serial %lu is older than the last one seen (%lu) - ignored (replay protection)",(unsigned long)serial,(unsigned long)last); free(pb); return; }
    if(serial==last){ free(pb); return; }
    /* strtok consumed the buffer: re-download for the full pass (simple and keeps the signed bytes authoritative) */
    free(pb); snprintf(u2,sizeof u2,"%s/revoked.txt",url); pb=http_get(u2,&pl); if(!pb) return;
    { char *z=(char*)realloc(pb,pl+1); z[pl]=0; pb=(unsigned char*)z; }
    { char *line; for(line=strtok((char*)pb,"\r\n");line;line=strtok(NULL,"\r\n")){
        if(!strncmp(line,"revoke ",7)){ char id[96]={0}; char *why; sscanf(line+7,"%95s",id); why=strchr(line+7,' '); why=why?why+1:(char*)""; while(*why==' ') why++;
            if(!id_ok(id)){ say("  [REJECT] unsafe patch id in revoked.txt"); continue; } revoke_patch(id,why); } } }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)==ERROR_SUCCESS){ RegSetValueExA(k,"RevokedSerial",0,REG_DWORD,(const BYTE*)&serial,4); RegCloseKey(k); }
    say("Revocation list serial %lu processed.",(unsigned long)serial); free(pb);
}
static int cmd_feed(const char *urlarg){
    char url[512], u2[600]; size_t il,got=0; int added=0,bad=0;
    if(urlarg) strncpy(url,urlarg,sizeof url-1), url[sizeof url-1]=0; else if(!get_feed_url(url,sizeof url)){ say("No feed URL. Use: wlu feed <url>   or   wlu feed-set <url>"); return 0; }
    size_t ul=strlen(url); while(ul&&url[ul-1]=='/') url[--ul]=0;
    say("Checking patch feed %s",url);
    process_revocations(url);
    snprintf(u2,sizeof u2,"%s/index.txt",url); unsigned char *idx=http_get(u2,&il);
    if(!idx){ say("  [FAIL] cannot download index.txt (no network, or this OS's TLS is too old for an https feed - use an http:// URL; patches are signed anyway)"); return 0; }
    char *z=(char*)realloc(idx,il+1); z[il]=0; char *line; char dir[MAX_PATH]; snprintf(dir,sizeof dir,"%s\\patches",g_instdir); mkdirs(dir);
    for(line=strtok(z,"\n");line;line=strtok(NULL,"\n")){
        char name[128],sha[80]; if(line[0]=='#'||sscanf(line,"%127s %79s",name,sha)!=2) continue;
        if(!safe_name(name)){ say("  [REJECT] unsafe file name in index"); bad++; continue; }
        { char idb[96]; strncpy(idb,name,sizeof idb-1); idb[sizeof idb-1]=0; idb[strlen(idb)-4]=0; if(is_revoked(idb)){ say("  [skip] %s was revoked by the server",name); continue; } }
        size_t pl,sl; unsigned char *pb,*sb; snprintf(u2,sizeof u2,"%s/%s",url,name); pb=http_get(u2,&pl);
        snprintf(u2,sizeof u2,"%s/%s.sig",url,name); sb=pb?http_get(u2,&sl):NULL;
        unsigned char h[32]; char hx[65]; if(pb){ wlu_sha256(pb,pl,h); wlu_hex(h,32,hx); }
        if(!pb||!sb){ say("  [FAIL] %s: download failed",name); bad++; }
        else if(_stricmp(hx,sha)){ say("  [REJECT] %s: hash differs from index",name); bad++; }
        else if(!wlu_verify_signature(pb,pl,(char*)sb,sl)){ say("  [REJECT] %s: BAD SIGNATURE - discarded",name); bad++; }
        else { char fp[MAX_PATH],tmp[MAX_PATH+8]; snprintf(fp,sizeof fp,"%s\\%s",dir,name); snprintf(tmp,sizeof tmp,"%s.tmp",fp);
            DeleteFileA(tmp); char sp[MAX_PATH+8],stmp[MAX_PATH+16]; snprintf(sp,sizeof sp,"%s.sig",fp); snprintf(stmp,sizeof stmp,"%s.tmp",sp); DeleteFileA(stmp);
            if(write_file(tmp,pb,pl)&&write_file(stmp,sb,sl)&&MoveFileExA(tmp,fp,MOVEFILE_REPLACE_EXISTING)&&MoveFileExA(stmp,sp,MOVEFILE_REPLACE_EXISTING)){ say("  [ OK ] %s verified and stored",name); added++; }
            else { say("  [FAIL] %s: cannot store",name); bad++; } }
        free(pb); free(sb); }
    free(z); say("Feed: %d verified patch file(s), %d rejected/failed.",added,bad); return bad==0;
}
static int schtask(const char *args){ char cmd[1024]; DWORD c; snprintf(cmd,sizeof cmd,"schtasks.exe %s",args); return run_wait(cmd,&c)&&c==0; }
static int cmd_feed_set(const char *url){
    HKEY k; if(!url||(strncmp(url,"http://",7)&&strncmp(url,"https://",8))){ say("Give an http:// or https:// URL."); return 0; }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)!=ERROR_SUCCESS) return 0;
    RegSetValueExA(k,"FeedUrl",0,REG_SZ,(const BYTE*)url,(DWORD)strlen(url)+1); RegCloseKey(k);
    char self[MAX_PATH],a[1024]; snprintf(self,sizeof self,"%s\\wlu.exe",g_instdir);
    schtask("/Delete /TN WLU-Feed /F");
    snprintf(a,sizeof a,"/Create /TN WLU-Feed /TR \"\\\"%s\\\" autoupdate --yes%s\" /SC DAILY /ST 03:00 /RU SYSTEM",self,g_system?" --system":"");
    say("Feed set to %s",url); say(schtask(a)?"Daily 03:00 auto-update task created (WLU-Feed).":"Could not create the scheduled task; run 'wlu autoupdate' manually or schedule it yourself.");
    return 1;
}
static int tool_exists(const char *n){ char b[MAX_PATH]; return SearchPathA(NULL,n,NULL,MAX_PATH,b,NULL)!=0; }
static void wu_out(const char *l){ say("%s",l); }
/* Real Windows Update: searches, downloads and installs through the Windows Update Agent API and reports Windows' own result codes. */
static int cmd_wu_list(void){ int reboot=0; say("Windows Update (list only):"); return wlu_windows_update(0,wu_out,&reboot)==0; }
static int cmd_system_update(void){
    int reboot=0, rc; DWORD code=0; char c[400];
    say("System update through the Windows Update Agent (the interface Windows Update itself uses):");
    rc=wlu_windows_update(1,wu_out,&reboot);
    say(rc==0?"Windows Update step finished.":"Windows Update step did NOT complete - see the message above; nothing is reported as done that was not.");
    if(reboot) say("A restart is required to finish installing.");
    if(tool_exists("winget.exe")){
        say("Apps: running winget (note: winget often cannot run from a background/SYSTEM task; run this command from your own administrator session if it fails).");
        snprintf(c,sizeof c,"winget.exe upgrade --all --silent --accept-package-agreements --accept-source-agreements");
        if(run_wait(c,&code)) say("  winget exit code %lu%s",(unsigned long)code,code==0?"":" (non-zero: some apps were not updated)"); else say("  could not start winget");
    } else say("Apps: [skip] winget is not installed (it comes with App Installer on Windows 10 1809+ and Windows 11).");
    return rc==0;
}
static int patch_recorded(const char *id){
    HKEY k; char key[96]; DWORD t,n; char v[2*MAX_PATH+2]; int r=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Patches",0,KEY_READ|view_flag(0),&k)!=ERROR_SUCCESS) return 0;
    n=sizeof v; r=RegQueryValueExA(k,id,NULL,&t,(LPBYTE)v,&n)==ERROR_SUCCESS;
    if(!r){ snprintf(key,sizeof key,"%scache-",id); n=sizeof v; r=RegQueryValueExA(k,key,NULL,&t,(LPBYTE)v,&n)==ERROR_SUCCESS; }
    RegCloseKey(k); return r;
}
/* What the Control Center shows as "WLU patches": every definition this PC has, and where it stands. */
static int cmd_patch_list(void){
    wlu_patch *ps=(wlu_patch*)calloc(WLU_MAX_PATCHES,sizeof *ps); int n,i,shown=0; load_patches(ps,&n);
    say("WLU patch list for this PC (%d definition(s) loaded):",n);
    for(i=0;i<n;i++){ const wlu_patch *p=&ps[i]; int applies=(p->osmask&g_osmask)&&!(p->arch==1&&g_is64)&&!(p->arch==2&&!g_is64);
        const char *st=is_revoked(p->id)?"REVOKED":!applies?"not for this PC":patch_recorded(p->id)?"applied":"available";
        say("  %-26s %-15s %s",p->id,st,p->title); shown++; }
    if(!shown) say("  (none yet - set a feed with 'wlu feed-set <url>' and run 'wlu autoupdate')");
    free(ps); return 1;
}
static int cmd_autoupdate(void){ int a=cmd_feed(NULL); int b=cmd_patches(); if(g_system) cmd_system_update(); return a&&b; }


static int confirm(const char *q);
/* ---------- feature updates (service packs, enablement packages, in-place upgrades) ---------- */
static int find_feature_file(const char *pattern, char *out){
    char dirs[2][MAX_PATH], self[MAX_PATH]; int d;
    GetModuleFileNameA(NULL,self,MAX_PATH); { char *sl=strrchr(self,'\\'); if(sl) *sl=0; }
    snprintf(dirs[0],MAX_PATH,"%s\\features",self); snprintf(dirs[1],MAX_PATH,"%s\\features",g_instdir);
    for(d=0;d<2;d++){ WIN32_FIND_DATAA fd; char pat[MAX_PATH]; HANDLE h; snprintf(pat,sizeof pat,"%s\\%s",dirs[d],pattern); h=FindFirstFileA(pat,&fd);
        if(h!=INVALID_HANDLE_VALUE){ snprintf(out,MAX_PATH,"%s\\%s",dirs[d],fd.cFileName); FindClose(h); return 1; } }
    return 0;
}
static int find_step_package(const wlu_step *st, char *out){
    char pat[64];
    snprintf(pat,sizeof pat,"*kb%s*.msu",st->kb); if(find_feature_file(pat,out)) return 1;
    snprintf(pat,sizeof pat,"*kb%s*.exe",st->kb); return find_feature_file(pat,out);
}
static int find_media(char *out){
    if(g_media[0]){ snprintf(out,MAX_PATH,"%s\\setup.exe",g_media); return GetFileAttributesA(out)!=INVALID_FILE_ATTRIBUTES; }
    return find_feature_file("media\\setup.exe",out);
}
static int enough_disk(void){
    char root[16]; ULARGE_INTEGER freeb,tot,totfree; const char *sd=getenv("SystemDrive");
    snprintf(root,sizeof root,"%s\\",sd&&*sd?sd:"C:");
    if(!GetDiskFreeSpaceExA(root,&freeb,&tot,&totfree)) return 1;   /* cannot tell: do not block */
    say("  free space on %s : %lu GB",root,(unsigned long)(freeb.QuadPart>>30)); return (freeb.QuadPart>>30)>=20;
}
static int run_cmd(char *cmd, DWORD *code){ return run_wait(cmd,code); }
static int cmd_features(const char *sub){
    const wlu_step *plan[4]; int n=wlu_feature_plan(g_osmask,g_minor,g_spmajor,plan,4), i, chosen=-1;
    int do_install=sub&&!strcmp(sub,"install"), do_check=sub&&!strcmp(sub,"check");
    say("Feature updates for %s (build %lu, service pack %lu)",WLU_TARGET_NAME,(unsigned long)g_build,(unsigned long)g_spmajor);
    if(n==0){ say("  No feature update from Microsoft applies to this version (it is current for what WLU can offer)."); return 1; }
    for(i=0;i<n;i++){ const wlu_step *st=plan[i]; char f[MAX_PATH]; const char *have="";
        if(st->kind==FK_SERVICEPACK||st->kind==FK_ENABLEMENT) have=find_step_package(st,f)?"  [package found in features folder]":"  [package NOT found in features folder]";
        else if(st->kind==FK_MEDIA) have=find_media(f)?"  [setup.exe found]":"  [no installation media given: use --media <folder> or features\\media]";
        say("%d. %s%s%s",i+1,st->to,st->recommended?"  (recommended)":"",have);
        if(st->kb[0]) say("     package: KB%s",st->kb);
        if(st->prereq[0]) say("     needs:   %s",st->prereq);
        if(st->note[0]) say("     note:    %s",st->note);
        if(g_stepid[0]?!strcmp(g_stepid,st->id):st->recommended) if(chosen<0) chosen=i; }
    if(!do_install&&!do_check){ say("\nRun 'wlu features install' to apply the recommended step (add --step <id> for another)."); return 1; }
    if(chosen<0){ say("No such step."); return 0; }
    { const wlu_step *st=plan[chosen]; char file[MAX_PATH], cmd[2*MAX_PATH+256]; DWORD code=0;
      if(st->kind==FK_INFO){ say("\nThis step cannot be automated: %s",st->note); return 0; }
      if(do_check&&st->kind!=FK_MEDIA){ say("'check' only applies to installation-media upgrades."); return 0; }
      if(st->kind==FK_MEDIA){
          if(!find_media(file)){ say("\nsetup.exe not found. Mount or extract the Microsoft installation media and pass --media <folder>."); return 0; }
          if(do_check){ snprintf(cmd,sizeof cmd,"\"%s\" /auto upgrade /quiet /compat scanonly%s",file,st->win11?" /eula accept":"");
              say("\nRunning a compatibility scan only (nothing is installed). This can take several minutes...");
              if(!run_cmd(cmd,&code)){ say("Cannot start setup."); return 0; }
              say("Scan finished. Setup exit code: 0x%lX (see Microsoft's Windows Setup documentation for its meaning).",(unsigned long)code); return 1; }
          if(!enough_disk()&&!g_force){ say("Less than 20 GB free. Free up space or use --force."); return 0; }
          say("\nIn-place upgrade to: %s\n  This replaces the Windows version on this PC, takes a long time and restarts the PC.\n  Make a full backup first. It cannot be undone by WLU.",st->to);
          if(!confirm("Start the upgrade?")) return 0;
          snprintf(cmd,sizeof cmd,"\"%s\" %s%s%s",file,st->args,st->win11?" /eula accept":"",g_ignore_warn?" /compat ignorewarning":"");
      } else {
          if(!find_step_package(st,file)){ say("\nPackage for KB%s not found. Download it from the Microsoft Update Catalog into the 'features' folder next to wlu.exe.",st->kb); return 0; }
          say("\nInstalling %s from %s",st->to,file);
          if(st->prereq[0]) say("Reminder: %s",st->prereq);
          if(!confirm("Install it now?")) return 0;
          { const char *ext=strrchr(file,'.');
            if(ext&&!_stricmp(ext,".msu")) snprintf(cmd,sizeof cmd,"wusa.exe \"%s\" %s",file,st->args[0]?st->args:"/quiet /norestart");
            else snprintf(cmd,sizeof cmd,"\"%s\" %s",file,st->args); } }
      fsredir_off(); if(!run_cmd(cmd,&code)){ fsredir_on(); say("Cannot start the installer."); return 0; } fsredir_on();
      if(code==0||code==3010){ say("Done%s. Restart the PC to finish. Afterwards run WLU's installer for the new version if it is still one WLU covers (your settings are kept).",code==3010?" (restart required)":""); return 1; }
      say("The installer returned exit code %lu (0x%lX).",(unsigned long)code,(unsigned long)code); return 0; }
}

/* ---------- install / uninstall / status ---------- */
static void set_instdir(void){
    char pf[MAX_PATH]; if(!GetEnvironmentVariableA("ProgramW6432",pf,MAX_PATH)) GetEnvironmentVariableA("ProgramFiles",pf,MAX_PATH);
    snprintf(g_instdir,MAX_PATH,"%s\\WLU",pf);
}
static void copy_dir(const char *src,const char *dst,const char *pattern){
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; snprintf(pat,sizeof pat,"%s\\%s",src,pattern);
    HANDLE h=FindFirstFileA(pat,&fd); if(h==INVALID_HANDLE_VALUE) return; mkdirs(dst);
    do{ char a[MAX_PATH],b[MAX_PATH]; snprintf(a,sizeof a,"%s\\%s",src,fd.cFileName); snprintf(b,sizeof b,"%s\\%s",dst,fd.cFileName);
        if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) CopyFileA(a,b,FALSE); }while(FindNextFileA(h,&fd));
    FindClose(h);
}
static int confirm(const char *q){
    if(g_yes) return 1; char buf[16]; printf("%s [y/N] ",q); fflush(stdout);
    if(!fgets(buf,sizeof buf,stdin)) return 0; return buf[0]=='y'||buf[0]=='Y';
}
static int cmd_install(void){
    char self[MAX_PATH],dst[MAX_PATH],dir[MAX_PATH]; HKEY k;
    GetModuleFileNameA(NULL,self,MAX_PATH); strcpy(dir,self); *strrchr(dir,'\\')=0;
    mkdirs(g_instdir); snprintf(dst,sizeof dst,"%s\\wlu.exe",g_instdir);
    if(_stricmp(self,dst)) CopyFileA(self,dst,FALSE);
    { char d2[MAX_PATH]; snprintf(d2,sizeof d2,"%s\\patches",g_instdir); copy_dir(dir,dir,"nonexistent"); char src[MAX_PATH]; snprintf(src,sizeof src,"%s\\patches",dir); if(_stricmp(src,d2)){ copy_dir(src,d2,"*.wlp"); copy_dir(src,d2,"*.sig"); } }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)==ERROR_SUCCESS){
        char un[MAX_PATH+32]; snprintf(un,sizeof un,"\"%s\" uninstall",dst);
        RegSetValueExA(k,"DisplayName",0,REG_SZ,(const BYTE*)"WLU - Windows Legacy Update ("WLU_TARGET_NAME")",(DWORD)strlen("WLU - Windows Legacy Update ("WLU_TARGET_NAME")")+1);
        RegSetValueExA(k,"DisplayVersion",0,REG_SZ,(const BYTE*)WLU_VERSION,(DWORD)strlen(WLU_VERSION)+1);
        RegSetValueExA(k,"UninstallString",0,REG_SZ,(const BYTE*)un,(DWORD)strlen(un)+1);
        RegSetValueExA(k,"Publisher",0,REG_SZ,(const BYTE*)"WLU Project",12); RegCloseKey(k); }
    say("Installed to %s",g_instdir);
    cmd_hardening(); cmd_patches();
    say("\nNext: put official hotfixes in %s\\updates and run:  wlu updates",g_instdir);
    return 1;
}
static int cmd_uninstall(void){
    say("Reverting WLU changes..."); schtask("/Delete /TN WLU-Feed /F"); restore_patches(); restore_tweaks();
    RegDeleteKeyA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU");
    say("Settings reverted. Patched-file backups remain in %s\\backup; delete that folder manually when done.",g_instdir);
    say("(The program folder cannot delete the running exe; remove %s after this exits.)",g_instdir);
    return 1;
}
static int cmd_status(void){
    int i,v;
    say("WLU %s for %s",WLU_VERSION,WLU_TARGET_NAME);
    for(i=0;i<NTW;i++){ if(!(TW[i].os&g_effmask)) continue; HKEY k; DWORD d=0,sz=4,t; int has=0;
        if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,TW[i].key,0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){
            has=RegQueryValueExA(k,TW[i].val,NULL,&t,(LPBYTE)&d,&sz)==ERROR_SUCCESS; RegCloseKey(k); }
        say("  %-12s %s%s",TW[i].id, has&&d==TW[i].data?"APPLIED":"not applied", (TW[i].flags&TW_STRICT)?"  (strict only)":""); }
    (void)v;
    HKEY k; if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU\\Patches",0,KEY_READ|view_flag(0),&k)==ERROR_SUCCESS){
        DWORD n=0; RegQueryInfoKeyA(k,NULL,NULL,NULL,NULL,NULL,NULL,&n,NULL,NULL,NULL,NULL); say("  patched files recorded: %lu",n); RegCloseKey(k); }
    return 1;
}
static int cmd_hash(const char *f){
    size_t l; unsigned char *b=f?read_file(f,&l):NULL,h[32]; char hx[65];
    if(!b){ puts("cannot read file"); return 0; } wlu_sha256(b,l,h); wlu_hex(h,32,hx); printf("%s  %s\n",hx,f); free(b); return 1;
}

int main(int argc,char **argv){
    char osn[64]; const char *cmd=NULL,*arg=NULL; int i,rc=1;
    g_osmask=detect_os(osn,sizeof osn); g_effmask=g_osmask|wlu_family(g_osmask); g_is64=detect_wow64(); set_instdir();
    for(i=1;i<argc;i++){
        if(!strcmp(argv[i],"--yes")||!strcmp(argv[i],"-y")) g_yes=1;
        else if(!strcmp(argv[i],"--strict")) g_strict=1;
        else if(!strcmp(argv[i],"--allow-unsigned")) g_allow_unsigned=1;
        else if(!strcmp(argv[i],"--system")) g_system=1;
        else if(!strcmp(argv[i],"--force")) g_force=1;
        else if(!strcmp(argv[i],"--ignore-warnings")) g_ignore_warn=1;
        else if(!strcmp(argv[i],"--media")&&i+1<argc) strncpy(g_media,argv[++i],MAX_PATH-1);
        else if(!strcmp(argv[i],"--step")&&i+1<argc) strncpy(g_stepid,argv[++i],sizeof g_stepid-1);
        else if(!strcmp(argv[i],"--without")&&i+1<argc&&g_nwithout<32){ strncpy(g_without[g_nwithout++],argv[++i],31); }
        else if(!cmd) cmd=argv[i]; else if(!arg) arg=argv[i];
    }
    printf("WLU %s - Windows Legacy Update micropatcher (%s installer)\nDetected: Windows %s, %s\n\n",WLU_VERSION,WLU_TARGET_NAME,osn,g_is64?"64-bit":"32-bit");
    if(cmd&&!strcmp(cmd,"hash")) return cmd_hash(arg)?0:1;
    if(!(g_osmask&WLU_TARGET_MASK)){
        printf("This installer is for %s only. Use the WLU installer that matches your Windows version (Windows Server has its own installers, named WLU-Setup-server*.exe).\n",WLU_TARGET_NAME);
        if(!cmd) { printf("Press Enter..."); getchar(); } return 2; }
    if(!wlu_server_arch_ok(g_osmask,g_is64) && !(cmd&&!strcmp(cmd,"uninstall"))){
        printf("This is a 32-bit edition of %s. WLU does not support 32-bit Windows Server releases, so it will not change this system.\n"
               "Use Microsoft's own updates, or move to a 64-bit Windows Server.\n",WLU_TARGET_NAME);
        if(!cmd){ printf("Press Enter..."); getchar(); } return 5; }
    if((WLU_TARGET_MASK & OSM_MODERN) && !(cmd&&!strcmp(cmd,"uninstall"))){
        char desc[256]; const char *why=edition_block_reason(desc,sizeof desc);
        if(why){
            printf("This PC runs %s.\nThat is %s. Microsoft supports those editions on its own schedule (Long-Term Servicing and IoT editions\nfor years longer than the standard releases), so WLU will not change it. Use Microsoft's own updates.\n",desc,why);
            if(!cmd){ printf("Press Enter..."); getchar(); } return 4; } }
    { HKEY k; if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU",0,NULL,0,KEY_WRITE|view_flag(0),NULL,&k,NULL)!=ERROR_SUCCESS){
        puts("Administrator rights are required. Right-click the installer and choose 'Run as administrator'.");
        if(!cmd){ printf("Press Enter..."); getchar(); } return 3; } RegCloseKey(k); }
    { char lp[MAX_PATH]; mkdirs(g_instdir); snprintf(lp,sizeof lp,"%s\\wlu.log",g_instdir); g_log=fopen(lp,"a"); }
    if(!cmd){   /* double-clicked */
        printf("This will install WLU on this PC: apply security hardening and any matching micropatches.\nEvery change is recorded and reversible with 'wlu uninstall'.\n\n");
        if(!confirm("Continue?")){ puts("Cancelled."); return 0; }
        rc=cmd_install()?0:1; printf("\nPress Enter..."); getchar(); return rc;
    }
    if(!strcmp(cmd,"install")){ if(!confirm("Install WLU and apply changes?")) return 0; rc=!cmd_install(); }
    else if(!strcmp(cmd,"apply")) rc=!(cmd_hardening()&cmd_patches());
    else if(!strcmp(cmd,"status")) rc=!cmd_status();
    else if(!strcmp(cmd,"updates")) rc=!cmd_updates(arg);
    else if(!strcmp(cmd,"features")) rc=!cmd_features(arg);
    else if(!strcmp(cmd,"feed")) rc=!cmd_feed(arg);
    else if(!strcmp(cmd,"feed-set")) rc=!cmd_feed_set(arg);
    else if(!strcmp(cmd,"wu-list")) rc=!cmd_wu_list();
    else if(!strcmp(cmd,"patch-list")) rc=!cmd_patch_list();
    else if(!strcmp(cmd,"system-update")){ if(!g_yes&&!confirm("Ask Windows Update to install updates and update apps now?")) return 1; rc=!cmd_system_update(); }
    else if(!strcmp(cmd,"autoupdate")) rc=!cmd_autoupdate();
    else if(!strcmp(cmd,"uninstall")){ if(!confirm("Revert all WLU changes?")) return 0; rc=!cmd_uninstall(); }
    else { puts("Commands: install | apply | status | updates [dir] | features [install|check] | feed [url] | feed-set <url> [--system] | autoupdate [--system] | system-update | wu-list | patch-list | uninstall | hash <file>\nOptions:  --yes --strict --without <id> --media <dir> --step <id> --force --ignore-warnings --allow-unsigned (testing only)"); rc=1; }
    if(g_log) fclose(g_log); return rc;
}
