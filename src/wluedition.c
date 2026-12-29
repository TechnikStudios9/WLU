#include "wluedition.h"
#include <stddef.h>

static char lc(char c){ return (c>='A'&&c<='Z')?(char)(c+32):c; }
static int starts_ci(const char *s, const char *p){ while(*p){ if(lc(*s)!=lc(*p)) return 0; s++; p++; } return 1; }
static int contains_ci(const char *s, const char *needle){ if(!s) return 0; for(;*s;s++) if(starts_ci(s,needle)) return 1; return 0; }

const char *wlu_edition_blocked(const char *edition_id, const char *product_name, const char *install_type, int product_type){
    if(product_type!=0 && product_type!=1) return "a Windows Server edition";
    if(install_type && contains_ci(install_type,"server")) return "a Windows Server edition";
    if(!edition_id || !edition_id[0]) return "an edition WLU could not identify";
    /* EnterpriseS / EnterpriseSN / ... = Long-Term Servicing Branch/Channel (LTSB, LTSC) */
    if(starts_ci(edition_id,"Enterprise") && lc(edition_id[10])=='s') return "a Long-Term Servicing (LTSB/LTSC) edition";
    if(contains_ci(product_name,"LTSC") || contains_ci(product_name,"LTSB")) return "a Long-Term Servicing (LTSB/LTSC) edition";
    if(starts_ci(edition_id,"IoT") || contains_ci(product_name,"IoT")) return "a Windows IoT edition";
    if(contains_ci(edition_id,"server") || contains_ci(product_name,"server")) return "a Windows Server edition";
    return NULL;
}
