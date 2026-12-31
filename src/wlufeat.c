#include "wlufeat.h"
#include "patchcore.h"

#define SETUP_NOTE "Needs Microsoft installation media (ISO or Media Creation Tool output) that you download yourself; WLU never bundles it."
static const wlu_step XP_SP3  = {"xp-sp3","Windows XP Service Pack 3","936929",FK_SERVICEPACK,"/quiet /norestart",0,1,
    "Windows XP 32-bit with SP1 or later.","Download the SP3 package yourself; WLU runs it."};
static const wlu_step S2003_SP2={"s2003-sp2","Windows Server 2003 Service Pack 2","914961",FK_SERVICEPACK,"",0,1,
    "Server 2003 with SP1 or later (32-bit; x64 has its own package).","Microsoft's switches for this package are not confirmed here, so WLU runs it with none; its own windows will appear."};
static const wlu_step VISTA_SP1={"vista-sp1","Windows Vista Service Pack 1","",FK_INFO,"",0,1,
    "Microsoft requires SP1 before SP2.","Install Vista SP1 first (package not listed here), then run this again."};
static const wlu_step VISTA_SP2={"vista-sp2","Windows Vista Service Pack 2","948465",FK_SERVICEPACK,"",0,1,
    "Vista SP1 installed.","Microsoft does not document silent switches for this package, so WLU runs it with no switches; its own windows will appear."};
static const wlu_step W7_SP1  = {"w7-sp1","Windows 7 Service Pack 1","976932",FK_SERVICEPACK,"/quiet /norestart",0,1,
    "Windows 7 RTM; close other programs.","Download the SP1 package yourself; WLU runs it."};
static const wlu_step W8_INFO = {"w8-81","Windows 8.1","",FK_INFO,"",0,1,
    "","Windows 8 RTM is out of support. Upgrade to 8.1 from the Microsoft Store or Windows 8.1 media; WLU does not automate it."};
static const wlu_step W10_MEDIA_FB={"w10-22h2-media","Windows 10 version 22H2 (installation media)","",FK_MEDIA,"/auto upgrade /quiet /dynamicupdate disable",0,0,
    "Back up first; about 20 GB free on the system drive.","Alternative to the enablement package. " SETUP_NOTE};
static const wlu_step W10_EKB = {"w10-22h2-ekb","Windows 10 version 22H2","5015684",FK_ENABLEMENT,"/quiet /norestart",0,1,
    "Windows 10 2004, 20H2, 21H1 or 21H2 with the latest cumulative update; one restart.",
    "Enablement package: these versions share one servicing branch. 22H2 is the final Windows 10 release and is outside WLU's coverage by design."};
static const wlu_step W10_MEDIA={"w10-22h2-media","Windows 10 version 22H2 (installation media)","",FK_MEDIA,"/auto upgrade /quiet /dynamicupdate disable",0,1,
    "Back up first; about 20 GB free on the system drive.","Versions up to 1909 cannot use an enablement package, so a full in-place upgrade is needed. " SETUP_NOTE};
static const wlu_step W11_MEDIA={"w11-media","Windows 11 (current release, installation media)","",FK_MEDIA,"/auto upgrade /quiet /dynamicupdate disable",1,1,
    "Back up first; about 20 GB free; hardware must meet Windows 11 requirements.","These Windows 11 versions have no enablement path to a supported build. " SETUP_NOTE};
static const wlu_step W11_MEDIA_FB={"w11-media","Windows 11 (current release, installation media)","",FK_MEDIA,"/auto upgrade /quiet /dynamicupdate disable",1,0,
    "Back up first; about 20 GB free; hardware must meet Windows 11 requirements.","Alternative to the enablement package. " SETUP_NOTE};
static const wlu_step W11_23H2 ={"w11-23h2-ekb","Windows 11 version 23H2","5027397",FK_ENABLEMENT,"/quiet /norestart",0,0,
    "Windows 11 22H2 with cumulative update KB5031455 or later; one restart.","23H2 is itself out of support for Home/Pro; prefer the media upgrade."};
static const wlu_step W11_25H2 ={"w11-25h2-ekb","Windows 11 version 25H2","5054156",FK_ENABLEMENT,"/quiet /norestart",0,1,
    "Windows 11 24H2 with cumulative update KB5064081 or later; one restart.","Enablement package; 25H2 is the supported release for Home and Pro."};

#define W10_OLD (OSM_W10_1507|OSM_W10_1511|OSM_W10_1607|OSM_W10_1703|OSM_W10_1709|OSM_W10_1803|OSM_W10_1809|OSM_W10_1903|OSM_W10_1909)
#define W10_EKB_OK (OSM_W10_2004|OSM_W10_20H2|OSM_W10_21H1|OSM_W10_21H2)

int wlu_feature_plan(unsigned os, unsigned minor, unsigned sp, const wlu_step **out, int max){
    int n=0;
#define ADD(s) do{ if(n<max) out[n++]=&(s); }while(0)
    if(os==OSM_XP){ if(minor==1 && sp<3) ADD(XP_SP3); }
    else if(os==OSM_VISTA){ if(sp==0) ADD(VISTA_SP1); else if(sp==1) ADD(VISTA_SP2); }
    else if(os==OSM_W7){ if(sp<1) ADD(W7_SP1); }
    else if(os==OSM_W8){ ADD(W8_INFO); }
    else if(os==OSM_S2003||os==OSM_S2003R2){ if(sp<2) ADD(S2003_SP2); }
    else if(os==OSM_S2008){ if(sp==1) ADD(VISTA_SP2); }
    else if(os==OSM_S2008R2){ if(sp<1) ADD(W7_SP1); }
    else if(os & W10_OLD){ ADD(W10_MEDIA); }
    else if(os & W10_EKB_OK){ ADD(W10_EKB); ADD(W10_MEDIA_FB); }
    else if(os==OSM_W11_21H2 || os==OSM_W11_23H2){ ADD(W11_MEDIA); }
    else if(os==OSM_W11_22H2){ ADD(W11_MEDIA); ADD(W11_23H2); }
    else if(os==OSM_W11_24H2){ ADD(W11_25H2); ADD(W11_MEDIA_FB); }
    return n;
}
