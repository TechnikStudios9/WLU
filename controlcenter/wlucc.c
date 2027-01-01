/*
 * WLU Control Center - finds WLU / WLU2 on this PC and acts as its update center.
 * It does not patch anything itself: every action runs the real wlu.exe / wlu2.exe (or a WLU installer)
 * that it found, shows the output, and asks before anything that changes the system.
 */
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ccutil.h"

#define MAXI 64
enum { K_WLU = 1, K_WLU2 = 2 };
typedef struct { int kind; int installed; char path[MAX_PATH]; char ver[48]; } item;
static item g_it[MAXI]; static int g_n;
static HWND hMain, hList, hOut, hUrl, hBtn[13]; static HFONT hFont;
static volatile LONG g_busy;
enum { ID_LIST = 100, ID_OUT, ID_URL, B_SCAN = 200, B_STATUS, B_UPDATE, B_APPLY, B_FEAT, B_TASK, B_FEED, B_INST, B_UNINST, B_OPEN, B_PLIST, B_WLIST, B_WINST, B_COUNT };
#define WM_OUT (WM_APP + 1)
#define WM_DONE (WM_APP + 2)

static void out_append(const char *t) { /* normalise to CRLF for the edit control */
    int n = GetWindowTextLengthA(hOut); SendMessageA(hOut, EM_SETSEL, n, n);
    char *b = (char *)malloc(strlen(t) * 2 + 1), *d = b; const char *s;
    for (s = t; *s; s++) { if (*s == '\n' && (s == t || s[-1] != '\r')) *d++ = '\r'; *d++ = *s; } *d = 0;
    SendMessageA(hOut, EM_REPLACESEL, FALSE, (LPARAM)b); free(b);
}
static void say(const char *f, ...) { char b[1024]; va_list a; va_start(a, f); _vsnprintf(b, sizeof b - 3, f, a); va_end(a); b[sizeof b - 3] = 0; strcat(b, "\n"); out_append(b); }

static int exists(const char *p) { DWORD a = GetFileAttributesA(p); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }
static void add_item(int kind, int installed, const char *path, const char *ver) {
    int i; if (g_n >= MAXI) return;
    for (i = 0; i < g_n; i++) if (!_stricmp(g_it[i].path, path)) return;
    g_it[g_n].kind = kind; g_it[g_n].installed = installed; strncpy(g_it[g_n].path, path, MAX_PATH - 1); g_it[g_n].path[MAX_PATH - 1] = 0;
    strncpy(g_it[g_n].ver, ver ? ver : "", 47); g_it[g_n].ver[47] = 0; g_n++;
}
static int reg_str(REGSAM view, const char *key, const char *val, char *out, DWORD n) {
    HKEY k; DWORD t; int ok = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | view, &k) == ERROR_SUCCESS) {
        DWORD sz = n - 1; ok = RegQueryValueExA(k, val, NULL, &t, (LPBYTE)out, &sz) == ERROR_SUCCESS && t == REG_SZ; if (ok) out[sz] = 0; RegCloseKey(k); }
    return ok;
}
static void probe_dir(int kind, const char *base) { /* base = ...\Program Files */
    char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s\\%s", base, kind == K_WLU ? "WLU" : "WLU2", kind == K_WLU ? "wlu.exe" : "wlu2.exe");
    if (exists(p)) add_item(kind, 1, p, NULL);
}
static void scan_installers(const char *dir) {
    char pat[MAX_PATH]; WIN32_FIND_DATAA fd; HANDLE h; if (!dir || !dir[0]) return;
    snprintf(pat, sizeof pat, "%s\\WLU*-Setup-*.exe", dir); h = FindFirstFileA(pat, &fd); if (h == INVALID_HANDLE_VALUE) return;
    do { int k = cc_installer_kind(fd.cFileName); if (k) { char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", dir, fd.cFileName); add_item(k, 0, p, NULL); } } while (FindNextFileA(h, &fd));
    FindClose(h);
}
static void do_scan(void) {
    char b[MAX_PATH], v[64]; int i; static const struct { const char *key; int kind; } UK[] = {
        { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU", K_WLU }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WLU2", K_WLU2 } };
    g_n = 0; SendMessageA(hList, LB_RESETCONTENT, 0, 0);
    /* 1. uninstall registry entries (both registry views) */
    for (i = 0; i < 2; i++) { int vw; for (vw = 0; vw < 2; vw++) {
        REGSAM view = vw ? 0x0100 /*KEY_WOW64_64KEY*/ : 0x0200 /*KEY_WOW64_32KEY*/;
        if (reg_str(view, UK[i].key, "UninstallString", b, sizeof b)) {
            char *q = b; char path[MAX_PATH]; if (*q == '"') { q++; char *e = strchr(q, '"'); if (e) *e = 0; } else { char *e = strstr(q, ".exe"); if (e) e[4] = 0; }
            strncpy(path, q, MAX_PATH - 1); path[MAX_PATH - 1] = 0; if (!reg_str(view, UK[i].key, "DisplayVersion", v, sizeof v)) v[0] = 0;
            if (exists(path)) add_item(UK[i].kind, 1, path, v); } } }
    /* 2. standard folders on every fixed drive */
    { DWORD dm = GetLogicalDrives(); int d; for (d = 0; d < 26; d++) if (dm & (1u << d)) { char root[8]; snprintf(root, sizeof root, "%c:\\", 'A' + d);
        if (GetDriveTypeA(root) != DRIVE_FIXED) continue; char pf[MAX_PATH]; int k;
        for (k = 1; k <= 2; k++) { snprintf(pf, sizeof pf, "%c:\\Program Files", 'A' + d); probe_dir(k, pf); snprintf(pf, sizeof pf, "%c:\\Program Files (x86)", 'A' + d); probe_dir(k, pf); } } }
    /* 3. installers lying around: next to this program, Downloads, Desktop */
    { char me[MAX_PATH], up[MAX_PATH], t[MAX_PATH]; GetModuleFileNameA(NULL, me, MAX_PATH); char *s = strrchr(me, '\\'); if (s) *s = 0; scan_installers(me);
      if (GetEnvironmentVariableA("USERPROFILE", up, MAX_PATH)) { snprintf(t, sizeof t, "%s\\Downloads", up); scan_installers(t); snprintf(t, sizeof t, "%s\\Desktop", up); scan_installers(t); } }
    for (i = 0; i < g_n; i++) { char line[MAX_PATH + 96];
        snprintf(line, sizeof line, "[%s %s] %s%s%s", g_it[i].kind == K_WLU ? "WLU" : "WLU2", g_it[i].installed ? "installed" : "installer", g_it[i].path, g_it[i].ver[0] ? "  v" : "", g_it[i].ver);
        SendMessageA(hList, LB_ADDSTRING, 0, (LPARAM)line); }
    if (g_n) SendMessageA(hList, LB_SETCURSEL, 0, 0);
    say("Scan finished: %d item(s) found.%s", g_n, g_n ? "" : " No WLU on this PC. Put a WLU-Setup-*.exe next to this program or in Downloads and press Rescan.");
}

/* ---- running a found program, output shown live-ish ---- */
typedef struct { char cmd[MAX_PATH + 300]; } job;
static DWORD WINAPI run_thread(LPVOID p) {
    job *j = (job *)p; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r, w; STARTUPINFOA si; PROCESS_INFORMATION pi;
    if (!CreatePipe(&r, &w, &sa, 0)) { PostMessageA(hMain, WM_OUT, 0, (LPARAM)_strdup("Cannot create pipe.\n")); goto end; }
    SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.hStdOutput = w; si.hStdError = w; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.wShowWindow = SW_HIDE;
    char cl[sizeof j->cmd]; strcpy(cl, j->cmd);
    if (!CreateProcessA(NULL, cl, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        char m[200]; snprintf(m, sizeof m, "Could not start the program (error %lu).\n", GetLastError()); PostMessageA(hMain, WM_OUT, 0, (LPARAM)_strdup(m)); CloseHandle(r); CloseHandle(w); goto end; }
    CloseHandle(w);
    { char buf[1024]; DWORD got; while (ReadFile(r, buf, sizeof buf - 1, &got, NULL) && got) { buf[got] = 0; PostMessageA(hMain, WM_OUT, 0, (LPARAM)_strdup(buf)); } }
    { DWORD code = 0; WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
      char m[80]; snprintf(m, sizeof m, "\n[finished, exit code %lu]\n", code); PostMessageA(hMain, WM_OUT, 0, (LPARAM)_strdup(m)); }
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(r);
end: free(j); PostMessageA(hMain, WM_DONE, 0, 0); return 0;
}
static void run_cmd(const char *exe, const char *args) {
    job *j; if (InterlockedCompareExchange(&g_busy, 1, 0)) return;
    j = (job *)malloc(sizeof *j); snprintf(j->cmd, sizeof j->cmd, "\"%s\" %s", exe, args);
    { int i; for (i = 0; i < B_COUNT - B_SCAN; i++) EnableWindow(hBtn[i], FALSE); }
    say("\n> %s", j->cmd); CloseHandle(CreateThread(NULL, 0, run_thread, j, 0, NULL));
}
static item *sel(void) { int i = (int)SendMessageA(hList, LB_GETCURSEL, 0, 0); return (i >= 0 && i < g_n) ? &g_it[i] : NULL; }
static int ask(const char *q) { return MessageBoxA(hMain, q, "WLU Control Center", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES; }

static void on_button(int id) {
    item *it = sel(); char args[400];
    if (id == B_SCAN) { do_scan(); return; }
    if (!it) { say("Select an item in the list first."); return; }
    if (!it->installed) {
        if (id == B_INST) { if (ask("Install WLU from this installer?\n\nIt applies reversible hardening settings and copies itself to Program Files. It has not been tested on every Windows version; make a restore point first.")) run_cmd(it->path, "install --yes"); }
        else if (id == B_OPEN) { char d[MAX_PATH]; strcpy(d, it->path); *strrchr(d, '\\') = 0; ShellExecuteA(hMain, "open", d, NULL, NULL, SW_SHOWNORMAL); }
        else say("That entry is only an installer. Use Install (or run it yourself).");
        return; }
    switch (id) {
    case B_STATUS: run_cmd(it->path, "status"); break;
    case B_PLIST: if (it->kind == K_WLU) run_cmd(it->path, "patch-list"); else say("WLU2 does not have a patch list yet."); break;
    case B_WLIST: if (it->kind == K_WLU) run_cmd(it->path, "wu-list"); else say("Windows Update listing needs WLU (Windows XP and newer)."); break;
    case B_WINST: if (it->kind != K_WLU) { say("Installing Windows updates needs WLU (Windows XP and newer)."); break; }
        if (ask("Ask Windows Update to download and install all pending updates now, and update apps with winget if it is installed?\n\nThis can take a long time and may need a restart.")) run_cmd(it->path, "system-update --yes"); break;
    case B_UPDATE: if (ask("Download the signed patch feed and apply new patches now?\n\nPatches are only applied if their signature verifies.")) run_cmd(it->path, "autoupdate --yes"); break;
    case B_APPLY: if (ask("Re-apply WLU's hardening settings and installed patches?")) run_cmd(it->path, "apply --yes"); break;
    case B_FEAT: if (it->kind == K_WLU) run_cmd(it->path, "features"); else run_cmd(it->path, "features"); break;
    case B_TASK: { char c[400]; snprintf(c, sizeof c, "%s", "schtasks.exe /Query /TN WLU-Feed /V /FO LIST"); say("\n> %s", c); run_cmd("schtasks.exe", "/Query /TN WLU-Feed /V /FO LIST"); } break;
    case B_FEED: { char u[320]; GetWindowTextA(hUrl, u, sizeof u);
        if (!cc_url_ok(u)) { say("Feed URL rejected: use a plain http:// or https:// address (letters, digits and : / . _ ~ - ? = + only)."); break; }
        if (ask("Set this as the patch feed and create the daily 03:00 update task?")) { snprintf(args, sizeof args, "feed-set %s", u); run_cmd(it->path, args); } } break;
    case B_UNINST: if (ask("Uninstall WLU and revert the settings it changed?")) run_cmd(it->path, "uninstall --yes"); break;
    case B_OPEN: { char d[MAX_PATH]; strcpy(d, it->path); *strrchr(d, '\\') = 0; ShellExecuteA(hMain, "open", d, NULL, NULL, SW_SHOWNORMAL); } break;
    }
}
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        static const char *L[] = { "Rescan", "Status", "Update now", "Re-apply", "Feature updates", "Auto-update task", "Set feed", "Install", "Uninstall", "Open folder", "WLU patches", "Windows updates", "Install Windows updates" };
        int i; hMain = h; hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        CreateWindowA("STATIC", "WLU found on this PC (WLU 2000-era installs show as WLU2):", WS_CHILD | WS_VISIBLE, 10, 8, 560, 16, h, NULL, NULL, NULL);
        hList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY, 10, 28, 660, 110, h, (HMENU)ID_LIST, NULL, NULL);
        for (i = 0; i < 13; i++) hBtn[i] = CreateWindowA("BUTTON", L[i], WS_CHILD | WS_VISIBLE | WS_TABSTOP, 10 + (i % 5) * 133, 146 + (i / 5) * 30, 128, 26, h, (HMENU)(INT_PTR)(B_SCAN + i), NULL, NULL);
        CreateWindowA("STATIC", "Feed URL:", WS_CHILD | WS_VISIBLE, 10, 242, 60, 16, h, NULL, NULL, NULL);
        hUrl = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "http://", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 72, 238, 598, 22, h, (HMENU)ID_URL, NULL, NULL);
        hOut = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 10, 268, 660, 200, h, (HMENU)ID_OUT, NULL, NULL);
        { HWND c = GetWindow(h, GW_CHILD); for (; c; c = GetWindow(c, GW_HWNDNEXT)) SendMessageA(c, WM_SETFONT, (WPARAM)hFont, TRUE); }
        SendMessageA(hOut, EM_SETLIMITTEXT, 1000000, 0);
        say("WLU Control Center. Scanning is read-only; nothing changes until you press an action and confirm.\n"); do_scan(); return 0; }
    case WM_COMMAND: if (HIWORD(w) == BN_CLICKED && LOWORD(w) >= B_SCAN && LOWORD(w) < B_COUNT) on_button(LOWORD(w)); return 0;
    case WM_OUT: out_append((char *)l); free((void *)l); return 0;
    case WM_DONE: { int i; for (i = 0; i < B_COUNT - B_SCAN; i++) EnableWindow(hBtn[i], TRUE); InterlockedExchange(&g_busy, 0); return 0; }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h, m, w, l);
}
int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cl, int sh) {
    WNDCLASSA wc; MSG m; HWND h; (void)hp; (void)cl;
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = wp; wc.hInstance = hi; wc.hCursor = LoadCursor(NULL, IDC_ARROW); wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); wc.lpszClassName = "WLUCC";
    RegisterClassA(&wc);
    h = CreateWindowA("WLUCC", "WLU Control Center", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 698, 514, NULL, NULL, hi, NULL);
    ShowWindow(h, sh); UpdateWindow(h);
    while (GetMessageA(&m, NULL, 0, 0) > 0) { if (!IsDialogMessageA(h, &m)) { TranslateMessage(&m); DispatchMessageA(&m); } }
    return 0;
}
