#include "../src/wluedition.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(c) do{ if(!(c)){ printf("FAIL line %d: %s\n",__LINE__,#c); fails++; } }while(0)
int main(void){
    /* allowed: ordinary client editions */
    CHECK(!wlu_edition_blocked("Core","Windows 10 Home","Client",1));
    CHECK(!wlu_edition_blocked("Professional","Windows 10 Pro","Client",1));
    CHECK(!wlu_edition_blocked("Enterprise","Windows 10 Enterprise","Client",1));
    CHECK(!wlu_edition_blocked("Education","Windows 10 Education","Client",1));
    CHECK(!wlu_edition_blocked("CoreSingleLanguage","Windows 11 Home Single Language","Client",1));
    CHECK(!wlu_edition_blocked("ProfessionalWorkstation","Windows 10 Pro for Workstations","Client",1));
    /* blocked: LTSB / LTSC (Windows 10 and Windows 11 Enterprise LTSC 2024) */
    CHECK(wlu_edition_blocked("EnterpriseS","Windows 10 Enterprise LTSC 2019","Client",1));
    CHECK(wlu_edition_blocked("EnterpriseS","Windows 10 Enterprise 2016 LTSB","Client",1));
    CHECK(wlu_edition_blocked("EnterpriseSN","Windows 10 Enterprise N LTSC 2021","Client",1));
    CHECK(wlu_edition_blocked("EnterpriseS","Windows 11 Enterprise LTSC 2024","Client",1));
    CHECK(wlu_edition_blocked("Enterprise","Windows 10 Enterprise LTSC 2021","Client",1));   /* caught by product name alone */
    /* blocked: IoT, Server, unknown */
    CHECK(wlu_edition_blocked("IoTEnterpriseS","Windows 10 IoT Enterprise LTSC 2021","Client",1));
    CHECK(wlu_edition_blocked("IoTEnterprise","Windows 10 IoT Enterprise","Client",1));
    CHECK(wlu_edition_blocked("ServerStandard","Windows Server 2016 Standard","Server",3));
    CHECK(wlu_edition_blocked("Professional","Windows 10 Pro","Client",3));                  /* server product type wins */
    CHECK(wlu_edition_blocked("ServerStandard","Windows Server 2019 Standard","Server Core",0));
    CHECK(wlu_edition_blocked(NULL,"Windows 10",NULL,1));                                    /* fail closed */
    CHECK(wlu_edition_blocked("","",NULL,1));
    CHECK(!strcmp(wlu_edition_blocked("EnterpriseS","","",1),"a Long-Term Servicing (LTSB/LTSC) edition"));
    printf(fails?"%d FAILED\n":"edition tests passed\n",fails); return fails!=0;
}
