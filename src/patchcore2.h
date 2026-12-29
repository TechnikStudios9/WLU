/* WLU2 patch engine: freestanding (no libc beyond memcpy/memcmp/memset), so it runs on Windows 95 without msvcrt.dll
 * and is unit-testable on any host. */
#ifndef WLU2_PATCHCORE_H
#define WLU2_PATCHCORE_H
#include <stddef.h>

#define OSM_95    1u
#define OSM_98    2u
#define OSM_98SE  4u
#define OSM_ME    8u
#define OSM_NT4   16u
#define OSM_2000  32u
#define OSM_ALL   63u
#define OSM_9X    (OSM_95|OSM_98|OSM_98SE|OSM_ME)
#define OSM_NT    (OSM_NT4|OSM_2000)

#define WLU_MAX_EDITS 16
#define WLU_MAX_PATCHES 64

typedef struct { unsigned long off; int len; unsigned char exp[32]; unsigned char neu[32]; } wlu_edit;
typedef struct {
    char id[64]; char title[160]; unsigned osmask;
    char file[260];                       /* may contain %WINDIR% and %SYSDIR% */
    unsigned char sha_before[32]; int has_before;
    unsigned char sha_after[32];  int has_after;
    int nedits; wlu_edit e[WLU_MAX_EDITS];
} wlu_patch;

enum { WLU_APPLIED = 0, WLU_ALREADY = 1, WLU_NOTAPPLICABLE = 2, WLU_RESULT_BAD = 3 };

/* platform: 1 = Win9x family, 2 = NT family (OSVERSIONINFO.dwPlatformId). Returns one OSM_* bit or 0. */
unsigned wlu2_os_from_version(unsigned platform, unsigned major, unsigned minor, unsigned build);
void wlu_sha256(const unsigned char *data, size_t n, unsigned char out[32]);
void wlu_hex(const unsigned char *d, size_t n, char *out);
int  wlu_parse(const char *text, wlu_patch *out, int max, char *err, size_t errlen);
int  wlu_apply_buf(const wlu_patch *p, unsigned char *buf, size_t len);
int  wlu_revert_buf(const wlu_patch *p, unsigned char *buf, size_t len);
#endif
