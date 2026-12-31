/* WLU patch engine - portable core (no Windows APIs) so it can be unit-tested anywhere. */
#ifndef WLU_PATCHCORE_H
#define WLU_PATCHCORE_H
#include <stddef.h>

#define OSM_XP    1u
#define OSM_VISTA 2u
#define OSM_W7    4u
#define OSM_W8    8u
#define OSM_W81   16u
#define OSM_W11_21H2 32u   /* build 22000 */
#define OSM_W11_22H2 64u   /* build 22621 */
#define OSM_W11_23H2 128u  /* build 22631 */
#define OSM_W11_24H2 256u  /* build 26100 (25H2 is 26200: not matched) */
#define OSM_W10_1507 512u  /* build 10240 */
#define OSM_W10_1511 1024u  /* build 10586 */
#define OSM_W10_1607 2048u  /* build 14393 */
#define OSM_W10_1703 4096u  /* build 15063 */
#define OSM_W10_1709 8192u  /* build 16299 */
#define OSM_W10_1803 16384u  /* build 17134 */
#define OSM_W10_1809 32768u  /* build 17763 */
#define OSM_W10_1903 65536u  /* build 18362 */
#define OSM_W10_1909 131072u  /* build 18363 */
#define OSM_W10_2004 262144u  /* build 19041 */
#define OSM_W10_20H2 524288u  /* build 19042 */
#define OSM_W10_21H1 1048576u  /* build 19043 */
#define OSM_W10_21H2 2097152u  /* build 19044 */
#define OSM_CLIENT_ALL 4194303u  /* bits 0-21: client Windows (XP..11) */
/* Windows Server: distinct bits, selected only when the product type is not "workstation". */
#define OSM_S2003   4194304u    /* 5.2 server */
#define OSM_S2003R2 8388608u    /* 5.2 server with SM_SERVERR2 */
#define OSM_S2008   16777216u   /* 6.0 server */
#define OSM_S2008R2 33554432u   /* 6.1 server */
#define OSM_S2012   67108864u   /* 6.2 server */
#define OSM_S2012R2 134217728u  /* 6.3 server */
#define OSM_S2016   268435456u  /* 10.0 build 14393 server */
#define OSM_S2019   536870912u  /* 10.0 build 17763 server */
#define OSM_SERVER_ALL 1069547520u
#define OSM_ALL   1073741823u  /* 30 bits */

#define WLU_MAX_EDITS 16
#define WLU_MAX_PATCHES 64

typedef struct {
    unsigned long off;
    int len;
    unsigned char exp[32];
    unsigned char neu[32];
} wlu_edit;

typedef struct {
    char id[64];
    char title[160];
    unsigned osmask;          /* OSM_* bits */
    int arch;                 /* 0 any, 1 x86, 2 x64 */
    char file[260];           /* may contain %ENV% */
    unsigned char sha_before[32]; int has_before;
    unsigned char sha_after[32];  int has_after;
    int nedits;
    wlu_edit e[WLU_MAX_EDITS];
} wlu_patch;

enum { WLU_APPLIED = 0, WLU_ALREADY = 1, WLU_NOTAPPLICABLE = 2, WLU_RESULT_BAD = 3 };

/* Maps an NT version (as returned by RtlGetVersion) to exactly one OSM_* bit, or 0 if unsupported. */
unsigned wlu_os_from_version(unsigned major, unsigned minor, unsigned build);
/* Server OS bit for a NT version when the product type is not workstation (r2 = GetSystemMetrics(SM_SERVERR2) != 0); 0 if not a supported server. */
unsigned wlu_server_from_version(unsigned major, unsigned minor, unsigned build, int r2);
/* The client OSM_* bit a server shares its hardening settings with (XP for 2003, Vista for 2008, ...); returns 0 for client bits. */
unsigned wlu_family(unsigned os);
/* WLU supports Windows Server on 64-bit only: returns 0 for a Server OS bit on a 32-bit system, 1 otherwise. */
int wlu_server_arch_ok(unsigned os, int is64);
void wlu_sha256(const unsigned char *data, size_t n, unsigned char out[32]);
void wlu_hex(const unsigned char *d, size_t n, char *out);          /* out needs 2n+1 */
int  wlu_parse(const char *text, wlu_patch *out, int max, char *err, size_t errlen);
/* Patches buf in place. Verifies before AND after; reverts on failure. */
int  wlu_apply_buf(const wlu_patch *p, unsigned char *buf, size_t len);
/* Reverse of apply (used by tests / tooling). */
int  wlu_revert_buf(const wlu_patch *p, unsigned char *buf, size_t len);
#endif
