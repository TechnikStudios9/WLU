#include "../src/wlufeat.h"
#include "../src/patchcore.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } }while(0)
int main(void){
    const wlu_step *s[4]; int n;
    n=wlu_feature_plan(OSM_XP,1,2,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"936929") && s[0]->kind==FK_SERVICEPACK);
    CHECK(wlu_feature_plan(OSM_XP,1,3,s,4)==0);            /* already SP3 */
    CHECK(wlu_feature_plan(OSM_XP,2,2,s,4)==0);            /* XP x64: no package listed */
    n=wlu_feature_plan(OSM_VISTA,0,0,s,4); CHECK(n==1 && s[0]->kind==FK_INFO);
    n=wlu_feature_plan(OSM_VISTA,0,1,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"948465") && s[0]->args[0]==0);  /* switches never guessed */
    CHECK(wlu_feature_plan(OSM_VISTA,0,2,s,4)==0);
    n=wlu_feature_plan(OSM_W7,1,0,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"976932")); CHECK(wlu_feature_plan(OSM_W7,1,1,s,4)==0);
    CHECK(wlu_feature_plan(OSM_W81,3,0,s,4)==0);
    n=wlu_feature_plan(OSM_W10_1809,0,0,s,4); CHECK(n==1 && s[0]->kind==FK_MEDIA && !s[0]->win11);    /* no EKB below 2004 */
    n=wlu_feature_plan(OSM_W10_1909,0,0,s,4); CHECK(n==1 && s[0]->kind==FK_MEDIA);
    n=wlu_feature_plan(OSM_W10_2004,0,0,s,4); CHECK(n==2 && !strcmp(s[0]->kb,"5015684") && s[0]->recommended && !s[1]->recommended);
    n=wlu_feature_plan(OSM_W10_21H2,0,0,s,4); CHECK(n==2 && s[0]->kind==FK_ENABLEMENT);
    n=wlu_feature_plan(OSM_W11_21H2,0,0,s,4); CHECK(n==1 && s[0]->kind==FK_MEDIA && s[0]->win11);
    n=wlu_feature_plan(OSM_W11_22H2,0,0,s,4); CHECK(n==2 && s[0]->kind==FK_MEDIA && !strcmp(s[1]->kb,"5027397") && !s[1]->recommended);
    n=wlu_feature_plan(OSM_W11_23H2,0,0,s,4); CHECK(n==1 && s[0]->kind==FK_MEDIA);
    n=wlu_feature_plan(OSM_W11_24H2,0,0,s,4); CHECK(n==2 && !strcmp(s[0]->kb,"5054156") && s[0]->recommended);
    CHECK(wlu_feature_plan(0,0,0,s,4)==0);
    n=wlu_feature_plan(OSM_S2003,2,1,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"914961") && !s[0]->args[0]);
    CHECK(wlu_feature_plan(OSM_S2003R2,2,2,s,4)==0);
    n=wlu_feature_plan(OSM_S2008,0,1,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"948465"));
    n=wlu_feature_plan(OSM_S2008R2,1,0,s,4); CHECK(n==1 && !strcmp(s[0]->kb,"976932"));
    CHECK(wlu_feature_plan(OSM_S2012,2,0,s,4)==0 && wlu_feature_plan(OSM_S2016,0,0,s,4)==0);
    printf(fails?"%d FAILED\n":"feature plan tests passed\n",fails); return fails!=0;
}
