/* WLU feature-update planner: maps the running Windows build to the Microsoft-supported next step.
 * Portable (no Windows APIs) so it is unit-tested on any host. Facts here come from Microsoft's KB pages. */
#ifndef WLU_FEATH_H
#define WLU_FEATH_H
typedef enum { FK_INFO = 0, FK_SERVICEPACK, FK_ENABLEMENT, FK_MEDIA } wlu_fkind;
typedef struct {
    const char *id;       /* stable id for --step */
    const char *to;       /* what the PC becomes */
    const char *kb;       /* KB number without "KB", or "" (media / unknown) */
    wlu_fkind kind;
    const char *args;     /* installer switches that are documented; "" = none known (never guessed) */
    int win11;            /* MEDIA only: setup of Windows 11 (needs /eula accept) */
    int recommended;
    const char *prereq;
    const char *note;
} wlu_step;

/* os = one OSM_* bit; minor = NT minor (XP 5.1 vs XP x64 5.2); sp = service pack major. Returns step count (<= max). */
int wlu_feature_plan(unsigned os, unsigned minor, unsigned sp, const wlu_step **out, int max);
#endif
