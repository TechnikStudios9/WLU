/*
 * WLU2 - Windows Legacy Update 2: micropatcher for Windows 95, 98, 98 SE, Me, NT 4.0 and 2000.
 * One source, one installer per OS (see Makefile). Each build refuses to run on any other OS.
 * Freestanding: no C runtime, only kernel32/advapi32/user32 calls that exist on Windows 95.
 *
 *   wlu2 install | apply | status | updates [dir] | features [install] | feed [url] | feed-set <url> | autoupdate | uninstall | hash <file>
 *   options: --yes  --strict  --quiet  --without <id>  --allow-unsigned
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include "mini.h"
#include "patchcore2.h"
#include "sigverify.h"

#ifndef WLU2_TARGET_MASK
#define WLU2_TARGET_MASK OSM_98
#define WLU2_TARGET_NAME "Windows 98"
#endif
#define WLU2_VERSION "1.0.0"

static int g_yes, g_strict, g_quiet, g_allow_unsigned, g_nwithout;
static unsigned g_os, g_platform, g_sp; static char g_csd[128];
static char g_without[16][32];
static HANDLE g_out, g_in, g_log = INVALID_HANDLE_VALUE;
static char g_instdir[MAX_PATH], g_windir[MAX_PATH], g_sysdir[MAX_PATH];

/* ---------- output ---------- */
static void emit(HANDLE h, const char *s){ DWORD w; if(h!=INVALID_HANDLE_VALUE && h) WriteFile(h,s,(DWORD)m_len(s),&w,NULL); }
static void say(const char *fmt, ...){
    char buf[1100]; va_list ap; int n; va_start(ap,fmt); n=wvsprintfA(buf,fmt,ap); va_end(ap);
    if(n>1090) n=1090; buf[n++]='\r'; buf[n++]='\n'; buf[n]=0;
    emit(g_out,buf); emit(g_log,buf);
}
static void *xalloc(size_t n){ return HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,n?n:1); }
static void xfree(void *p){ if(p) HeapFree(GetProcessHeap(),0,p); }

/* ---------- OS ---------- */
static unsigned detect_os(char *name, int n){
    OSVERSIONINFOA v; v.dwOSVersionInfoSize=sizeof v; GetVersionExA(&v);
    g_platform=v.dwPlatformId; m_cpy(g_csd,v.szCSDVersion,sizeof g_csd);
    { const char *q=m_str(v.szCSDVersion,"Service Pack "); g_sp=q?(unsigned)m_atoi(q+13):0; }
    wsprintfA(name,"%lu.%lu build %lu",v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber&0xFFFFu); (void)n;
    return wlu2_os_from_version(v.dwPlatformId,v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber);
}
static int is_nt(void){ return g_platform==VER_PLATFORM_WIN32_NT; }

/* ---------- hardening table ---------- */
#define TW_STRICT 1
typedef struct { const char *id,*desc; unsigned os; unsigned flags; const char *key,*val; DWORD dw; const char *sz; } tweak;
#define SCH "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\"
static const tweak TW[] = {
 {"autorun","Disable AutoRun/AutoPlay on all drive types",OSM_ALL,0,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","NoDriveTypeAutoRun",255,0},
 {"pwlcache","Do not cache passwords in .PWL files",OSM_9X,0,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Network","DisablePwdCaching",1,0},
 {"anon","Restrict anonymous enumeration of accounts/shares",OSM_NT,0,"SYSTEM\\CurrentControlSet\\Control\\Lsa","RestrictAnonymous",1,0},
 {"nolmhash","Do not store LM password hashes (2000 SP2+)",OSM_2000,0,"SYSTEM\\CurrentControlSet\\Control\\Lsa","NoLMHash",1,0},
 {"ssl2c","Disable SSL 2.0 (client)",OSM_NT,0,SCH "SSL 2.0\\Client","Enabled",0,0},
 {"ssl2s","Disable SSL 2.0 (server)",OSM_NT,0,SCH "SSL 2.0\\Server","Enabled",0,0},
 {"pct1c","Disable PCT 1.0 (client)",OSM_NT,0,SCH "PCT 1.0\\Client","Enabled",0,0},
 {"pct1s","Disable PCT 1.0 (server)",OSM_NT,0,SCH "PCT 1.0\\Server","Enabled",0,0},
 {"msgr","Disable Messenger service (net send spam)",OSM_NT,0,"SYSTEM\\CurrentControlSet\\Services\\Messenger","Start",4,0},
 {"remotereg","Disable Remote Registry service",OSM_2000,0,"SYSTEM\\CurrentControlSet\\Services\\RemoteRegistry","Start",4,0},
 {"wsh","Disable Windows Script Host (.vbs/.js worms)",OSM_ALL,TW_STRICT,"SOFTWARE\\Microsoft\\Windows Script Host\\Settings","Enabled",0,"0"},
 {"ntlmv2","Send NTLMv2 only (LmCompatibilityLevel=3; needs NT4 SP4+)",OSM_NT,TW_STRICT,"SYSTEM\\CurrentControlSet\\Control\\Lsa","LmCompatibilityLevel",3,0},
 {"dcom","Disable DCOM (breaks DCOM apps)",OSM_NT,TW_STRICT,"SOFTWARE\\Microsoft\\Ole","EnableDCOM",0,"N"},
};
#define NTW ((int)(sizeof TW/sizeof TW[0]))

static int excluded(const char *id){ int i; for(i=0;i<g_nwithout;i++) if(!m_cmp(g_without[i],id)) return 1; return 0; }
static int tweak_active(const tweak *t){ if(!(t->os&g_os)) return 0; if((t->flags&TW_STRICT)&&!g_strict) return 0; return !excluded(t->id); }
/* Backup record per value: DWORD had, DWORD type, DWORD len, 64 bytes of data. */
typedef struct { DWORD had, type, len; unsigned char data[64]; } bkrec;
static int apply_tweak(int i){
    const tweak *t=&TW[i]; HKEY k,bk; bkrec r; DWORD sz=sizeof r.data; char name[16]; LONG q; DWORD rs;
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,t->key,0,NULL,0,KEY_READ|KEY_WRITE,NULL,&k,NULL)!=ERROR_SUCCESS) return 0;
    memset(&r,0,sizeof r); q=RegQueryValueExA(k,t->val,NULL,&r.type,r.data,&sz); r.had=(q==ERROR_SUCCESS); r.len=sz;
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2\\Backup",0,NULL,0,KEY_READ|KEY_WRITE,NULL,&bk,NULL)==ERROR_SUCCESS){
        wsprintfA(name,"t%d",i); rs=0;
        if(RegQueryValueExA(bk,name,NULL,NULL,NULL,&rs)!=ERROR_SUCCESS) RegSetValueExA(bk,name,0,REG_BINARY,(const BYTE*)&r,sizeof r);  /* first time only */
        RegCloseKey(bk); }
    if(t->sz) q=RegSetValueExA(k,t->val,0,REG_SZ,(const BYTE*)t->sz,(DWORD)m_len(t->sz)+1);
    else q=RegSetValueExA(k,t->val,0,REG_DWORD,(const BYTE*)&t->dw,4);
    RegCloseKey(k); return q==ERROR_SUCCESS;
}
static void restore_tweaks(void){
    HKEY bk; int i; if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2\\Backup",0,KEY_READ|KEY_WRITE,&bk)!=ERROR_SUCCESS) return;
    for(i=0;i<NTW;i++){ char name[16]; bkrec r; DWORD rs=sizeof r; HKEY k; wsprintfA(name,"t%d",i);
        if(RegQueryValueExA(bk,name,NULL,NULL,(LPBYTE)&r,&rs)!=ERROR_SUCCESS||rs!=sizeof r) continue;
        if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,TW[i].key,0,KEY_WRITE,&k)==ERROR_SUCCESS){
            if(r.had) RegSetValueExA(k,TW[i].val,0,r.type,r.data,r.len); else RegDeleteValueA(k,TW[i].val);
            RegCloseKey(k); say("  restored %s",TW[i].id); } }
    RegCloseKey(bk);
}
static int cmd_hardening(void){
    int i,ok=0,bad=0; say("Applying hardening for %s:",WLU2_TARGET_NAME);
    for(i=0;i<NTW;i++){ int good; if(!tweak_active(&TW[i])) continue; good=apply_tweak(i);
        say("  [%s] %-10s %s",good?" ok ":"FAIL",TW[i].id,TW[i].desc); if(good) ok++; else bad++; }
    say("Hardening: %d applied, %d failed.",ok,bad); return bad==0;
}

/* ---------- files ---------- */
static unsigned char *read_file(const char *path, size_t *len){
    HANDLE h=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL); DWORD sz,got=0; unsigned char *b;
    if(h==INVALID_HANDLE_VALUE) return NULL; sz=GetFileSize(h,NULL);
    b=(unsigned char*)xalloc(sz+1);
    if(!b||sz==0xFFFFFFFFu||(sz&&!ReadFile(h,b,sz,&got,NULL))||got!=sz){ xfree(b); CloseHandle(h); return NULL; }
    CloseHandle(h); *len=sz; return b;
}
static int write_new(const char *path, const unsigned char *b, size_t len){
    HANDLE h=CreateFileA(path,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL); DWORD w=0; int ok;
    if(h==INVALID_HANDLE_VALUE) return 0;
    ok=WriteFile(h,b,(DWORD)len,&w,NULL)&&w==len; CloseHandle(h); if(!ok) DeleteFileA(path); return ok;
}
static void mkdirs(const char *path){
    char tmp[MAX_PATH]; int i; m_cpy(tmp,path,MAX_PATH);
    for(i=3;tmp[i];i++) if(tmp[i]=='\\'){ tmp[i]=0; CreateDirectoryA(tmp,NULL); tmp[i]='\\'; }
    CreateDirectoryA(tmp,NULL);
}
static const char *base_name(const char *p){ const char *s=m_rchr(p,'\\'); return s?s+1:p; }
static void dir_of(const char *p, char *out){ const char *s=m_rchr(p,'\\'); int n=s?(int)(s-p):0; m_cpy(out,p,n+1); out[n]=0; }

/* Expand %WINDIR% and %SYSDIR% (no reliance on ExpandEnvironmentStrings, absent on early Win95). */
static void expand(const char *in, char *out){
    int o=0; out[0]=0;
    while(*in && o<MAX_PATH-1){
        const char *rep=0; int skip=0;
        if(!m_ncmp(in,"%WINDIR%",8)){ rep=g_windir; skip=8; } else if(!m_ncmp(in,"%SYSDIR%",8)){ rep=g_sysdir; skip=8; }
        if(rep){ int l=m_len(rep); if(o+l>=MAX_PATH-1) break; m_cpy(out+o,rep,MAX_PATH-o); o+=l; in+=skip; } else out[o++]=*in++, out[o]=0;
    }
    out[o]=0;
}
static unsigned g_tmpseq;
static void tmp_name(const char *path, char *out){ char d[MAX_PATH]; dir_of(path,d); wsprintfA(out,"%s\\WLU%05lX.TMP",d,(unsigned long)(GetTickCount()&0xFFFFF)+g_tmpseq++); }

typedef BOOL (WINAPI *MoveFileExA_t)(LPCSTR,LPCSTR,DWORD);
/* Replace `path` with `data`. *pending is set when the swap only happens at the next reboot. */
static int replace_file(const char *path, const unsigned char *data, size_t len, int *pending){
    char tmp[MAX_PATH+16], aside[MAX_PATH+16]; *pending=0;
    tmp_name(path,tmp); if(!write_new(tmp,data,len)) return 0;
    wsprintfA(aside,"%s.wlu-old",path); SetFileAttributesA(aside,FILE_ATTRIBUTE_NORMAL); DeleteFileA(aside);
    /* 1) rename the old file aside (NTFS allows this even for loaded DLLs; elsewhere it fails if in use) */
    if(MoveFileA(path,aside)){ if(MoveFileA(tmp,path)) return 1; MoveFileA(aside,path); }
    if(is_nt()){
        /* 2) NT: have the kernel swap it at the next boot */
        MoveFileExA_t f=(MoveFileExA_t)GetProcAddress(GetModuleHandleA("kernel32.dll"),"MoveFileExA");
        if(f && f(tmp,path,MOVEFILE_DELAY_UNTIL_REBOOT|MOVEFILE_REPLACE_EXISTING)){ *pending=1; return 1; }
    } else {
        /* 2) Win9x: MoveFileEx is not supported; WININIT.INI [Rename] (8.3 names only) is processed at boot */
        char st[MAX_PATH], sp[MAX_PATH], ini[MAX_PATH+16];
        if(GetShortPathNameA(tmp,st,MAX_PATH) && GetShortPathNameA(path,sp,MAX_PATH)){
            wsprintfA(ini,"%s\\wininit.ini",g_windir);
            if(WritePrivateProfileStringA("rename",sp,st,ini)){ *pending=1; return 1; } }
    }
    DeleteFileA(tmp); return 0;
}

/* ---------- patches ---------- */
static void record_patch(const char *key, const char *path, const char *backup){
    HKEY k; char v[2*MAX_PATH+2]; wsprintfA(v,"%s|%s",path,backup);
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2\\Patches",0,NULL,0,KEY_WRITE,NULL,&k,NULL)==ERROR_SUCCESS){
        RegSetValueExA(k,key,0,REG_SZ,(const BYTE*)v,(DWORD)m_len(v)+1); RegCloseKey(k); }
}
static int patch_one_file(const wlu_patch *p, const char *path, const char *tag){
    size_t len; unsigned char *buf=read_file(path,&len), *orig; int r, rc=0;
    if(!buf){ say("  [skip] %s: %s not present",p->id,path); return 0; }
    orig=(unsigned char*)xalloc(len); if(!orig){ xfree(buf); return 0; } memcpy(orig,buf,len);
    r=wlu_apply_buf(p,buf,len);
    if(r==WLU_ALREADY) say("  [done] %s already applied to %s",p->id,path);
    else if(r==WLU_NOTAPPLICABLE) say("  [skip] %s: %s is a different build than this patch targets",p->id,path);
    else if(r==WLU_RESULT_BAD) say("  [FAIL] %s: result hash mismatch, nothing written",p->id);
    else {
        char bdir[MAX_PATH],bfile[MAX_PATH+64],key[96]; int pending=0;
        wsprintfA(bdir,"%s\\backup\\%s",g_instdir,p->id); mkdirs(bdir);
        wsprintfA(bfile,"%s\\%s%s",bdir,tag,base_name(path)); DeleteFileA(bfile);
        if(!write_new(bfile,orig,len)) say("  [FAIL] %s: cannot write backup",p->id);
        else if(!replace_file(path,buf,len,&pending)) say("  [FAIL] %s: cannot replace %s",p->id,path);
        else { wsprintfA(key,"%s%s",p->id,tag); record_patch(key,path,bfile);
               say(pending?"  [ OK ] %s queued for %s - REBOOT to finish":"  [ OK ] %s patched %s - reboot to load it",p->id,path); rc=1; }
    }
    xfree(orig); xfree(buf); return rc;
}
static void load_patches(wlu_patch *out, int *n){
    char self[MAX_PATH], dirs[2][MAX_PATH]; int d; *n=0;
    GetModuleFileNameA(NULL,self,MAX_PATH); dir_of(self,self);
    wsprintfA(dirs[0],"%s\\patches",self); wsprintfA(dirs[1],"%s\\patches",g_instdir);
    for(d=0;d<2;d++){
        WIN32_FIND_DATAA fd; char pat[MAX_PATH]; HANDLE h; wsprintfA(pat,"%s\\*.wlp",dirs[d]); h=FindFirstFileA(pat,&fd);
        if(h==INVALID_HANDLE_VALUE) continue;
        do{ char fp[MAX_PATH+8]; size_t l; unsigned char *txt; char err[160]; int c; char *z;
            wsprintfA(fp,"%s\\%s",dirs[d],fd.cFileName);
            if(m_len(fd.cFileName)<5 || m_icmp(fd.cFileName+m_len(fd.cFileName)-4,".wlp")) continue;   /* *.wlp also matches 8.3 aliases of longer names on 9x */
            txt=read_file(fp,&l); if(!txt) continue;
            if(!g_allow_unsigned){ char sp[MAX_PATH+16]; size_t sl; unsigned char *sg; int good;
                wsprintfA(sp,"%s.sig",fp); sg=read_file(sp,&sl); good=sg && wlu_verify_signature(txt,l,(char*)sg,sl); xfree(sg);
                if(!good){ say("  [REJECT] %s: missing or invalid signature - not applied",fd.cFileName); xfree(txt); continue; } }
            z=(char*)txt; z[l]=0;   /* read_file always leaves a spare byte */
            c=wlu_parse(z,out+*n,WLU_MAX_PATCHES-*n,err,sizeof err);
            if(c<0) say("  [FAIL] %s: %s",fd.cFileName,err); else *n+=c;
            xfree(txt);
        }while(FindNextFileA(h,&fd));
        FindClose(h); if(*n) return;
    }
}
static int cmd_patches(void){
    wlu_patch *ps=(wlu_patch*)xalloc(WLU_MAX_PATCHES*sizeof *ps); int n,i,applied=0;
    load_patches(ps,&n); say("Micropatches: %d definition(s) loaded.",n);
    for(i=0;i<n;i++){ wlu_patch *p=&ps[i]; char path[MAX_PATH];
        if(!(p->osmask&g_os)) continue; { int j,ex=0; for(j=0;j<g_nwithout;j++) if(!m_cmp(g_without[j],p->id)) ex=1; if(ex) continue; }
        expand(p->file,path); say("%s - %s",p->id,p->title);
        if(g_os==OSM_2000){   /* Windows File Protection restores system files from dllcache */
            char cache[MAX_PATH]; wsprintfA(cache,"%s\\dllcache\\%s",g_sysdir,base_name(path));
            if(GetFileAttributesA(cache)!=0xFFFFFFFFu) applied+=patch_one_file(p,cache,"cache-"); }
        applied+=patch_one_file(p,path,""); }
    xfree(ps); say("Micropatches: %d file(s) changed.",applied); return 1;
}
static void restore_patches(void){
    HKEY k; DWORD i=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2\\Patches",0,KEY_READ|KEY_WRITE,&k)!=ERROR_SUCCESS) return;
    for(;;){ char name[96], val[2*MAX_PATH+2]; DWORD nl=sizeof name, vl=sizeof val, t; char *bar; size_t l; unsigned char *b; int pending;
        if(RegEnumValueA(k,i,name,&nl,NULL,&t,(LPBYTE)val,&vl)!=ERROR_SUCCESS) break;
        bar=m_chr(val,'|'); if(!bar){ i++; continue; } *bar=0;
        b=read_file(bar+1,&l);
        if(b && replace_file(val,b,l,&pending)){ say(pending?"  queued revert of %s (reboot)":"  reverted %s",val); RegDeleteValueA(k,name); }
        else { say("  [FAIL] could not revert %s",val); i++; }
        xfree(b); }
    RegCloseKey(k);
}

/* ---------- Microsoft hotfixes ---------- */
static int cmd_updates(const char *dirarg){
    char dir[MAX_PATH], mf[MAX_PATH+16]; size_t l; char *txt,*line,*next; int done=0,fail=0,reboot=0;
    if(dirarg) m_cpy(dir,dirarg,MAX_PATH); else { GetModuleFileNameA(NULL,dir,MAX_PATH); dir_of(dir,dir); m_cat(dir,"\\updates",MAX_PATH); }
    wsprintfA(mf,"%s\\manifest.txt",dir); txt=(char*)read_file(mf,&l);
    if(!txt){ say("No manifest at %s",mf); return 0; }
    say("Installing Microsoft hotfixes from %s",dir);
    for(line=txt; line&&*line; line=next){
        char kb[40]="",file[200]="",sha[80]="-",*c,*tok[4]; int nt=0; unsigned char *fb; size_t fl; char fp[MAX_PATH+210], cmd[2*MAX_PATH+256], *args="";
        next=m_chr(line,'\n'); if(next){ *next++=0; }
        c=line; { int n=m_len(c); while(n&&(c[n-1]=='\r')) c[--n]=0; } while(*c==' ') c++;
        if(!*c||*c=='#') continue;
        while(nt<3 && *c){ tok[nt++]=c; while(*c&&*c!=' ') c++; if(*c){ *c++=0; while(*c==' ') c++; } }
        if(nt<2) continue; m_cpy(kb,tok[0],40); m_cpy(file,tok[1],200); if(nt>=3) m_cpy(sha,tok[2],80);
        if(*c) args=c;   /* everything after the hash is passed to the installer verbatim */
        wsprintfA(fp,"%s\\%s",dir,file); fb=read_file(fp,&fl);
        if(!fb){ say("  [miss] %s: %s not found",kb,file); continue; }
        if(m_cmp(sha,"-")){ unsigned char h[32]; char hx[65]; wlu_sha256(fb,fl,h); wlu_hex(h,32,hx);
            if(m_icmp(hx,sha)){ say("  [FAIL] %s: SHA-256 mismatch, refusing to run it",kb); xfree(fb); fail++; continue; } }
        else say("  [warn] %s: no SHA-256 in manifest; relying on Microsoft's signature only",kb);
        xfree(fb);
        { STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code=0; memset(&si,0,sizeof si); si.cb=sizeof si;
          wsprintfA(cmd,"\"%s\" %s",fp,args); say("  installing %s %s",kb,*args?"":"(no silent switches given: the installer may show windows)");
          if(!CreateProcessA(NULL,cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)){ say("  [FAIL] %s: cannot start installer",kb); fail++; continue; }
          WaitForSingleObject(pi.hProcess,INFINITE); GetExitCodeProcess(pi.hProcess,&code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
          if(code==0||code==3010){ say("  [ OK ] %s%s",kb,code==3010?" (reboot required)":""); done++; if(code==3010) reboot=1; }
          else { say("  [FAIL] %s exit code %lu",kb,(unsigned long)code); fail++; } }
    }
    xfree(txt); say("Hotfixes: %d installed, %d failed.%s",done,fail,reboot?" Reboot, then run again for the next batch.":""); return fail==0;
}

static int confirm(const char *q);

/* ---------- feature updates: service packs (the only feature updates these systems ever received) ---------- */
static int cmd_features(const char *sub){
    unsigned final_sp=0; const char *name="";
    say("Feature updates for %s (installed: %s)",WLU2_TARGET_NAME,g_csd[0]?g_csd:"no service pack");
    if(g_os==OSM_2000){ final_sp=4; name="Windows 2000 Service Pack 4"; }
    else if(g_os==OSM_NT4){ final_sp=6; name="Windows NT 4.0 Service Pack 6a"; }
    if(!final_sp){
        say("  %s never had service packs. Later releases (98 SE, Me, XP) are separate products that need their own media;",WLU2_TARGET_NAME);
        say("  WLU2 does not automate an operating-system upgrade."); return 1; }
    if(g_sp>=final_sp){ say("  Already at the final service pack (%s).",name); return 1; }
    say("  Available: %s. Microsoft's later hotfixes require it.",name);
    say("  Put the package in the 'features' folder next to wlu2.exe with a manifest.txt line, for example:");
    say("    SP%u  <package file name>  -  <silent switches documented for that package>",final_sp);
    say("  (switches are never guessed; without any, the package runs with its own windows).");
    if(sub&&!m_cmp(sub,"install")){ char dir[MAX_PATH]; GetModuleFileNameA(NULL,dir,MAX_PATH); dir_of(dir,dir); m_cat(dir,"\\features",MAX_PATH);
        say("\r\nInstalling from %s",dir); if(!confirm("A service pack changes system files and restarts the PC. Continue?")) return 0; return cmd_updates(dir); }
    say("\nRun 'wlu2 features install' to install it from the features folder."); return 1;
}

/* ---------- signed patch feed (WinInet, loaded on demand: needs Internet Explorer 3+ on Win95/NT4) ---------- */
typedef void* (WINAPI *pIOpen)(LPCSTR,DWORD,LPCSTR,LPCSTR,DWORD);
typedef void* (WINAPI *pIOpenUrl)(void*,LPCSTR,LPCSTR,DWORD,DWORD,DWORD_PTR);
typedef BOOL (WINAPI *pIRead)(void*,LPVOID,DWORD,LPDWORD);
typedef BOOL (WINAPI *pIClose)(void*);
typedef BOOL (WINAPI *pIQuery)(void*,DWORD,LPVOID,LPDWORD,LPDWORD);
#define MAX_FEED_FILE (1024*1024)
static unsigned char *http_get(const char *url, size_t *outlen){
    static HMODULE m; static pIOpen fo; static pIOpenUrl fu; static pIRead fr; static pIClose fc; static pIQuery fq;
    void *s,*r; unsigned char *buf=NULL; size_t n=0,cap=0; int ok=0; DWORD st=0,sz=sizeof st;
    if(!m){ m=LoadLibraryA("wininet.dll"); if(!m) return NULL;
        fo=(pIOpen)GetProcAddress(m,"InternetOpenA"); fu=(pIOpenUrl)GetProcAddress(m,"InternetOpenUrlA");
        fr=(pIRead)GetProcAddress(m,"InternetReadFile"); fc=(pIClose)GetProcAddress(m,"InternetCloseHandle"); fq=(pIQuery)GetProcAddress(m,"HttpQueryInfoA"); }
    if(!fo||!fu||!fr||!fc||!fq) return NULL;
    if(m_ncmp(url,"http://",7)&&m_ncmp(url,"https://",8)) return NULL;
    s=fo("WLU2/1.0",0,NULL,NULL,0); if(!s) return NULL;
    r=fu(s,url,NULL,0,0x80000000u|0x04000000u|0x200u /*RELOAD|NO_CACHE_WRITE|NO_UI*/,0);
    if(r){ fq(r,19|0x20000000,&st,&sz,NULL);
        if(st==200){ ok=1; for(;;){ unsigned char tmp[2048]; DWORD got=0; if(!fr(r,tmp,sizeof tmp,&got)){ ok=0; break; } if(!got) break;
            if(n+got>MAX_FEED_FILE){ ok=0; break; }
            if(n+got+1>cap){ unsigned char *nb; cap=(n+got+1)*2; nb=(unsigned char*)xalloc(cap); if(!nb){ ok=0; break; } if(buf){ memcpy(nb,buf,n); xfree(buf); } buf=nb; }
            memcpy(buf+n,tmp,got); n+=got; } }
        fc(r); }
    fc(s); if(!ok){ xfree(buf); return NULL; } if(!buf) buf=(unsigned char*)xalloc(1); *outlen=n; return buf;
}
static int safe_name(const char *n){
    int l=m_len(n),i; if(l<5||l>100||m_cmp(n+l-4,".wlp")) return 0;
    for(i=0;i<l;i++){ char c=n[i]; if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_')) return 0; }
    return m_str(n,"..")==NULL;
}
static int get_feed_url(char *out, DWORD n){
    HKEY k; DWORD t; int ok=0;
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2",0,KEY_READ,&k)==ERROR_SUCCESS){ ok=RegQueryValueExA(k,"FeedUrl",NULL,&t,(LPBYTE)out,&n)==ERROR_SUCCESS&&t==REG_SZ; RegCloseKey(k); }
    return ok;
}
static int cmd_feed(const char *urlarg){
    char url[512], u2[640], dir[MAX_PATH]; size_t il; int added=0,bad=0,ul; unsigned char *idx; char *line,*next;
    if(urlarg) m_cpy(url,urlarg,sizeof url); else if(!get_feed_url(url,sizeof url)){ say("No feed URL. Use: wlu2 feed <url>   or   wlu2 feed-set <url>"); return 0; }
    ul=m_len(url); while(ul&&url[ul-1]=='/') url[--ul]=0;
    say("Checking patch feed %s",url); wsprintfA(u2,"%s/index.txt",url); idx=http_get(u2,&il);
    if(!idx){ say("  [FAIL] cannot download index.txt (no network, or Internet Explorer's WinInet is missing). Patches are signed, so plain http:// is fine."); return 0; }
    idx[il]=0; wsprintfA(dir,"%s\\patches",g_instdir); mkdirs(dir);
    for(line=(char*)idx; line&&*line; line=next){ char name[128],sha[80]; char *c; int k=0;
        next=m_chr(line,'\n'); if(next) *next++=0; c=line; { int n=m_len(c); while(n&&c[n-1]=='\r') c[--n]=0; }
        if(*c=='#'||!*c) continue;
        while(*c&&*c!=' '&&k<127) name[k++]=*c++; name[k]=0; while(*c==' ') c++; m_cpy(sha,c,80);
        if(!safe_name(name)){ say("  [REJECT] unsafe file name in index"); bad++; continue; }
        { size_t pl=0,sl=0; unsigned char *pb,*sb=NULL,h[32]; char hx[65]; hx[0]=0;
          wsprintfA(u2,"%s/%s",url,name); pb=http_get(u2,&pl); if(pb){ wsprintfA(u2,"%s/%s.sig",url,name); sb=http_get(u2,&sl); wlu_sha256(pb,pl,h); wlu_hex(h,32,hx); }
          if(!pb||!sb) { say("  [FAIL] %s: download failed",name); bad++; }
          else if(m_icmp(hx,sha)){ say("  [REJECT] %s: hash differs from index",name); bad++; }
          else if(!wlu_verify_signature(pb,pl,(char*)sb,sl)){ say("  [REJECT] %s: BAD SIGNATURE - discarded",name); bad++; }
          else { char fp[MAX_PATH+8],tp[MAX_PATH+16],sp[MAX_PATH+16],ts[MAX_PATH+24];
              wsprintfA(fp,"%s\\%s",dir,name); wsprintfA(sp,"%s.sig",fp); tmp_name(fp,tp); tmp_name(sp,ts);
              if(write_new(tp,pb,pl)&&write_new(ts,sb,sl)){
                  DeleteFileA(fp); DeleteFileA(sp);
                  if(MoveFileA(tp,fp)&&MoveFileA(ts,sp)){ say("  [ OK ] %s verified and stored",name); added++; } else { say("  [FAIL] %s: cannot store",name); bad++; } }
              else { say("  [FAIL] %s: cannot store",name); bad++; } }
          xfree(pb); xfree(sb); }
    }
    xfree(idx); say("Feed: %d verified patch file(s), %d rejected/failed.",added,bad); return bad==0;
}
/* Auto-update: Run key (works on every WLU2 OS; no Task Scheduler exists on 95/98/Me/NT4). Runs at each logon. */
static int cmd_feed_set(const char *url){
    HKEY k; char self[MAX_PATH], v[MAX_PATH+40];
    if(!url||(m_ncmp(url,"http://",7)&&m_ncmp(url,"https://",8))){ say("Give an http:// or https:// URL."); return 0; }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2",0,NULL,0,KEY_WRITE,NULL,&k,NULL)!=ERROR_SUCCESS) return 0;
    RegSetValueExA(k,"FeedUrl",0,REG_SZ,(const BYTE*)url,(DWORD)m_len(url)+1); RegCloseKey(k);
    wsprintfA(self,"%s\\wlu2.exe",g_instdir); wsprintfA(v,"\"%s\" autoupdate --yes --quiet",self);
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",0,NULL,0,KEY_WRITE,NULL,&k,NULL)==ERROR_SUCCESS){
        RegSetValueExA(k,"WLU2",0,REG_SZ,(const BYTE*)v,(DWORD)m_len(v)+1); RegCloseKey(k); say("Feed set to %s; WLU2 will check it at every logon.",url); return 1; }
    say("Feed saved, but the logon task could not be created; run 'wlu2 autoupdate' manually."); return 1;
}
static int cmd_autoupdate(void){ int a=cmd_feed(NULL); int b=cmd_patches(); return a&&b; }

/* ---------- install / uninstall / status ---------- */
static int confirm(const char *q){
    char buf[8]; DWORD got=0; if(g_yes) return 1; emit(g_out,q); emit(g_out," [y/N] ");
    if(!ReadFile(g_in,buf,sizeof buf,&got,NULL)||!got) return 0; return buf[0]=='y'||buf[0]=='Y';
}
static void pause_key(void){ char b[8]; DWORD g; if(g_quiet) return; emit(g_out,"\r\nPress Enter..."); ReadFile(g_in,b,sizeof b,&g,NULL); }
static void set_dirs(void){
    HKEY k; char pf[MAX_PATH]; DWORD t, n=sizeof pf; int ok=0;
    GetWindowsDirectoryA(g_windir,MAX_PATH); GetSystemDirectoryA(g_sysdir,MAX_PATH);
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",0,KEY_READ,&k)==ERROR_SUCCESS){
        ok=RegQueryValueExA(k,"ProgramFilesDir",NULL,&t,(LPBYTE)pf,&n)==ERROR_SUCCESS&&t==REG_SZ; RegCloseKey(k); }
    if(!ok) m_cpy(pf,"C:\\Program Files",MAX_PATH);
    wsprintfA(g_instdir,"%s\\WLU2",pf);
}
static void copy_files(const char *src, const char *dst, const char *pattern){
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; wsprintfA(pat,"%s\\%s",src,pattern); h=FindFirstFileA(pat,&fd);
    if(h==INVALID_HANDLE_VALUE) return; mkdirs(dst);
    do{ char a[MAX_PATH+16],b[MAX_PATH+16]; wsprintfA(a,"%s\\%s",src,fd.cFileName); wsprintfA(b,"%s\\%s",dst,fd.cFileName);
        if(!(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) CopyFileA(a,b,FALSE); }while(FindNextFileA(h,&fd));
    FindClose(h);
}
static int cmd_install(void){
    char self[MAX_PATH],dst[MAX_PATH+16],dir[MAX_PATH],s1[MAX_PATH+16],d1[MAX_PATH+16]; HKEY k;
    GetModuleFileNameA(NULL,self,MAX_PATH); dir_of(self,dir); mkdirs(g_instdir); wsprintfA(dst,"%s\\wlu2.exe",g_instdir);
    if(m_icmp(self,dst)) CopyFileA(self,dst,FALSE);
    wsprintfA(s1,"%s\\patches",dir); wsprintfA(d1,"%s\\patches",g_instdir);
    if(m_icmp(s1,d1)){ copy_files(s1,d1,"*.wlp"); copy_files(s1,d1,"*.sig"); }
    if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU2",0,NULL,0,KEY_WRITE,NULL,&k,NULL)==ERROR_SUCCESS){
        char un[MAX_PATH+32]; static const char dn[]="WLU2 - Windows Legacy Update 2 (" WLU2_TARGET_NAME ")"; wsprintfA(un,"\"%s\" uninstall",dst);
        RegSetValueExA(k,"DisplayName",0,REG_SZ,(const BYTE*)dn,sizeof dn);
        RegSetValueExA(k,"UninstallString",0,REG_SZ,(const BYTE*)un,(DWORD)m_len(un)+1); RegCloseKey(k); }
    say("Installed to %s",g_instdir); cmd_hardening(); cmd_patches();
    say("\r\nNext: put official hotfixes in %s\\updates and run:  wlu2 updates",g_instdir); return 1;
}
static int cmd_uninstall(void){
    HKEY k; say("Reverting WLU2 changes...");
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_WRITE,&k)==ERROR_SUCCESS){ RegDeleteValueA(k,"WLU2"); RegCloseKey(k); }
    restore_patches(); restore_tweaks();
    RegDeleteKeyA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU2");
    say("Settings reverted. Patched-file backups remain in %s\\backup; delete that folder manually when done.",g_instdir);
    say("(A queued file swap is finished at the next reboot.)"); return 1;
}
static int cmd_status(void){
    int i; HKEY k; say("WLU2 %s for %s",WLU2_VERSION,WLU2_TARGET_NAME);
    for(i=0;i<NTW;i++){ int has=0,match=0; if(!(TW[i].os&g_os)) continue;
        if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,TW[i].key,0,KEY_READ,&k)==ERROR_SUCCESS){ DWORD t=0,sz=64; unsigned char d[64];
            if(RegQueryValueExA(k,TW[i].val,NULL,&t,d,&sz)==ERROR_SUCCESS){ has=1;
                if(TW[i].sz) match=(t==REG_SZ&&!m_cmp((char*)d,TW[i].sz)); else match=(t==REG_DWORD&&sz==4&&*(DWORD*)d==TW[i].dw); }
            RegCloseKey(k); }
        (void)has; say("  %-10s %s%s",TW[i].id,match?"APPLIED":"not applied",(TW[i].flags&TW_STRICT)?"  (strict only)":""); }
    if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2\\Patches",0,KEY_READ,&k)==ERROR_SUCCESS){ DWORD n=0;
        RegQueryInfoKeyA(k,NULL,NULL,NULL,NULL,NULL,NULL,&n,NULL,NULL,NULL,NULL); say("  patched files recorded: %lu",(unsigned long)n); RegCloseKey(k); }
    return 1;
}
static int cmd_hash(const char *f){
    size_t l; unsigned char *b=f?read_file(f,&l):NULL, h[32]; char hx[65];
    if(!b){ say("cannot read file"); return 0; } wlu_sha256(b,l,h); wlu_hex(h,32,hx); say("%s  %s",hx,f); xfree(b); return 1;
}

/* ---------- entry ---------- */
static int real_main(void){
    static char cl[1024]; char *argv[24]; int argc=0,i,rc=1; char osn[48]; const char *cmd=NULL,*arg=NULL; char *p;
    m_cpy(cl,GetCommandLineA(),sizeof cl); p=cl;
    while(*p && argc<24){ while(*p==' ') p++; if(!*p) break;
        if(*p=='"'){ argv[argc++]=++p; while(*p&&*p!='"') p++; } else { argv[argc++]=p; while(*p&&*p!=' ') p++; }
        if(*p) *p++=0; }
    g_out=GetStdHandle(STD_OUTPUT_HANDLE); g_in=GetStdHandle(STD_INPUT_HANDLE);
    g_os=detect_os(osn,sizeof osn); set_dirs();
    for(i=1;i<argc;i++){
        if(!m_cmp(argv[i],"--yes")||!m_cmp(argv[i],"-y")) g_yes=1;
        else if(!m_cmp(argv[i],"--strict")) g_strict=1;
        else if(!m_cmp(argv[i],"--quiet")) g_quiet=1;
        else if(!m_cmp(argv[i],"--allow-unsigned")) g_allow_unsigned=1;
        else if(!m_cmp(argv[i],"--without")&&i+1<argc&&g_nwithout<16) m_cpy(g_without[g_nwithout++],argv[++i],32);
        else if(!cmd) cmd=argv[i]; else if(!arg) arg=argv[i]; }
    if(!g_quiet) say("WLU2 %s - Windows Legacy Update 2 (%s installer)\r\nDetected: Windows %s (platform %lu)\r\n",WLU2_VERSION,WLU2_TARGET_NAME,osn,(unsigned long)g_platform);
    if(cmd&&!m_cmp(cmd,"hash")) return cmd_hash(arg)?0:1;
    if(!(g_os&WLU2_TARGET_MASK)){
        say("This installer is for %s only. Use the WLU2 installer that matches your Windows version.",WLU2_TARGET_NAME);
        say("(Windows XP and newer are handled by WLU, not WLU2.)"); if(!cmd) pause_key(); return 2; }
    { HKEY k; if(RegCreateKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\WLU2",0,NULL,0,KEY_WRITE,NULL,&k,NULL)!=ERROR_SUCCESS){
        say("Administrator rights are required. Log on as an administrator and run it again."); if(!cmd) pause_key(); return 3; } RegCloseKey(k); }
    { char lp[MAX_PATH+16]; mkdirs(g_instdir); wsprintfA(lp,"%s\\wlu2.log",g_instdir);
      g_log=CreateFileA(lp,GENERIC_WRITE,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL); if(g_log!=INVALID_HANDLE_VALUE) SetFilePointer(g_log,0,NULL,FILE_END); }
    if(!cmd){
        say("This will install WLU2 on this PC: apply security hardening and any matching micropatches.\r\nEvery change is recorded and reversible with 'wlu2 uninstall'.\r\n");
        if(!confirm("Continue?")){ say("Cancelled."); return 0; }
        rc=cmd_install()?0:1; pause_key(); return rc; }
    if(!m_cmp(cmd,"install")){ if(!confirm("Install WLU2 and apply changes?")) return 0; rc=!cmd_install(); }
    else if(!m_cmp(cmd,"apply")) rc=!(cmd_hardening()&cmd_patches());
    else if(!m_cmp(cmd,"status")) rc=!cmd_status();
    else if(!m_cmp(cmd,"updates")) rc=!cmd_updates(arg);
    else if(!m_cmp(cmd,"features")) rc=!cmd_features(arg);
    else if(!m_cmp(cmd,"feed")) rc=!cmd_feed(arg);
    else if(!m_cmp(cmd,"feed-set")) rc=!cmd_feed_set(arg);
    else if(!m_cmp(cmd,"autoupdate")) rc=!cmd_autoupdate();
    else if(!m_cmp(cmd,"uninstall")){ if(!confirm("Revert all WLU2 changes?")) return 0; rc=!cmd_uninstall(); }
    else { say("Commands: install | apply | status | updates [dir] | feed [url] | feed-set <url> | autoupdate | uninstall | hash <file>\r\nOptions:  --yes --strict --quiet --without <id> --allow-unsigned (testing only)"); rc=1; }
    if(g_log!=INVALID_HANDLE_VALUE) CloseHandle(g_log); return rc;
}
void wlu2_entry(void){ ExitProcess((UINT)real_main()); }
