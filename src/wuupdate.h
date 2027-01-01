/* Real Windows Update through the Windows Update Agent COM API (the supported interface used by Windows itself). */
#ifndef WLU_WUUPDATE_H
#define WLU_WUUPDATE_H
typedef void (*wlu_out_fn)(const char *line);
/* install=0: list pending updates only. install=1: download and install them. Returns 0 on success, nonzero on failure
 * (and says why through out). *reboot is set to 1 if Windows asks for a restart. */
int wlu_windows_update(int install, wlu_out_fn out, int *reboot);
#endif
