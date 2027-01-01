#define INITGUID
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <wuapi.h>
#include <stdio.h>
#include <string.h>
#include "wuupdate.h"
DEFINE_GUID(CLSID_UpdateCollection, 0x13639463, 0x00db, 0x4646, 0x80,0x3d, 0x52,0x80,0x26,0x14,0x0d,0x88);

static void bstr_line(wlu_out_fn out, const char *pre, BSTR b){
    char buf[600], t[480]; int n=0; if(b) n=WideCharToMultiByte(CP_ACP,0,b,-1,t,sizeof t-1,NULL,NULL); if(n<=0) t[0]=0; else t[n<(int)sizeof t?n:(int)sizeof t-1]=0;
    snprintf(buf,sizeof buf,"%s%s",pre,t); out(buf);
}
static const char *rc_text(OperationResultCode c){
    switch(c){ case orcNotStarted:return "not started"; case orcInProgress:return "in progress"; case orcSucceeded:return "succeeded";
        case orcSucceededWithErrors:return "succeeded with errors"; case orcFailed:return "FAILED"; case orcAborted:return "aborted"; }
    return "unknown";
}
int wlu_windows_update(int install, wlu_out_fn out, int *reboot){
    HRESULT hr; IUpdateSession *sess=NULL; IUpdateSearcher *srch=NULL; ISearchResult *res=NULL; IUpdateCollection *found=NULL, *todo=NULL;
    LONG n=0,i; int rc=1, inited=0; char b[400]; BSTR crit;
    *reboot=0;
    hr=CoInitializeEx(NULL,COINIT_MULTITHREADED); if(SUCCEEDED(hr)) inited=1; else if(hr!=RPC_E_CHANGED_MODE){ out("Windows Update: cannot start COM."); return 1; }
    hr=CoCreateInstance(&CLSID_UpdateSession,NULL,CLSCTX_INPROC_SERVER,&IID_IUpdateSession,(void**)&sess);
    if(FAILED(hr)){ snprintf(b,sizeof b,"Windows Update: the Windows Update Agent is not available on this PC (0x%08lX). On old Windows it is a separate Microsoft download (WUA 2.0 or later). Nothing was installed.",(unsigned long)hr); out(b); goto done; }
    hr=IUpdateSession_CreateUpdateSearcher(sess,&srch); if(FAILED(hr)){ out("Windows Update: cannot create the searcher."); goto done; }
    crit=SysAllocString(L"IsInstalled=0 and IsHidden=0 and Type='Software'");
    out("Windows Update: searching (this can take a few minutes)...");
    hr=IUpdateSearcher_Search(srch,crit,&res); SysFreeString(crit);
    if(FAILED(hr)){ snprintf(b,sizeof b,"Windows Update: search failed (0x%08lX). Check the network, the Windows Update service, and that this Windows version can still reach Microsoft's update servers.",(unsigned long)hr); out(b); goto done; }
    hr=ISearchResult_get_Updates(res,&found); if(FAILED(hr)){ out("Windows Update: cannot read search results."); goto done; }
    IUpdateCollection_get_Count(found,&n);
    snprintf(b,sizeof b,"Windows Update: %ld update(s) available.",(long)n); out(b);
    if(n==0){ rc=0; goto done; }
    hr=CoCreateInstance(&CLSID_UpdateCollection,NULL,CLSCTX_INPROC_SERVER,&IID_IUpdateCollection,(void**)&todo); if(FAILED(hr)){ out("Windows Update: cannot create a collection."); goto done; }
    for(i=0;i<n;i++){ IUpdate *u=NULL; BSTR title=NULL; VARIANT_BOOL dl=VARIANT_FALSE; LONG added;
        if(FAILED(IUpdateCollection_get_Item(found,i,&u))||!u) continue;
        IUpdate_get_Title(u,&title); bstr_line(out,"  - ",title); SysFreeString(title);
        if(install){ IUpdate_get_EulaAccepted(u,&dl); if(dl==VARIANT_FALSE) IUpdate_AcceptEula(u); IUpdateCollection_Add(todo,u,&added); }
        IUpdate_Release(u); }
    if(!install){ out("Listing only. Use 'wlu system-update' to install them."); rc=0; goto done; }
    { IUpdateDownloader *dlr=NULL; IDownloadResult *dres=NULL; OperationResultCode oc;
      out("Downloading...");
      hr=IUpdateSession_CreateUpdateDownloader(sess,&dlr); if(FAILED(hr)){ out("Windows Update: cannot create the downloader."); goto done; }
      IUpdateDownloader_put_Updates(dlr,todo); hr=IUpdateDownloader_Download(dlr,&dres);
      if(FAILED(hr)||FAILED(IDownloadResult_get_ResultCode(dres,&oc))||oc!=orcSucceeded){ snprintf(b,sizeof b,"Windows Update: download did not complete (0x%08lX). Nothing was installed.",(unsigned long)hr); out(b); if(dres) IDownloadResult_Release(dres); IUpdateDownloader_Release(dlr); goto done; }
      IDownloadResult_Release(dres); IUpdateDownloader_Release(dlr); }
    { IUpdateInstaller *ins=NULL; IInstallationResult *ir=NULL; OperationResultCode oc; VARIANT_BOOL rb=VARIANT_FALSE; HRESULT ihr;
      out("Installing...");
      hr=IUpdateSession_CreateUpdateInstaller(sess,(IUpdateInstaller **)&ins); if(FAILED(hr)){ out("Windows Update: cannot create the installer."); goto done; }
      IUpdateInstaller_put_Updates(ins,todo); IUpdateInstaller_put_AllowSourcePrompts(ins,VARIANT_FALSE);
      ihr=IUpdateInstaller_Install(ins,&ir);
      if(FAILED(ihr)||!ir){ snprintf(b,sizeof b,"Windows Update: install failed (0x%08lX).",(unsigned long)ihr); out(b); if(ir) IInstallationResult_Release(ir); IUpdateInstaller_Release(ins); goto done; }
      IInstallationResult_get_ResultCode(ir,&oc); IInstallationResult_get_RebootRequired(ir,&rb);
      { LONG k, cnt=0; IUpdateCollection_get_Count(todo,&cnt);
        for(k=0;k<cnt;k++){ IUpdate *u=NULL; IUpdateInstallationResult *ur=NULL; BSTR t=NULL; OperationResultCode uc=orcNotStarted; char line[64];
            IUpdateCollection_get_Item(todo,k,&u); if(!u) continue;
            if(SUCCEEDED(IInstallationResult_GetUpdateResult(ir,k,&ur))&&ur){ IUpdateInstallationResult_get_ResultCode(ur,&uc); IUpdateInstallationResult_Release(ur); }
            snprintf(line,sizeof line,"  [%s] ",rc_text(uc)); IUpdate_get_Title(u,&t); bstr_line(out,line,t); SysFreeString(t); IUpdate_Release(u); } }
      snprintf(b,sizeof b,"Windows Update: overall result: %s.%s",rc_text(oc),rb==VARIANT_TRUE?" A restart is required to finish.":""); out(b);
      *reboot=(rb==VARIANT_TRUE); rc=(oc==orcSucceeded||oc==orcSucceededWithErrors)?0:1;
      IInstallationResult_Release(ir); IUpdateInstaller_Release(ins); }
done:
    if(todo) IUpdateCollection_Release(todo); if(found) IUpdateCollection_Release(found); if(res) ISearchResult_Release(res);
    if(srch) IUpdateSearcher_Release(srch); if(sess) IUpdateSession_Release(sess); if(inited) CoUninitialize();
    return rc;
}
