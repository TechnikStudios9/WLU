# WLU2 – Windows Legacy Update 2

Sister project of WLU. WLU covers Windows XP and newer; **WLU2 covers Windows 95, 98, 98 SE, Me, NT 4.0 and 2000.**
One installer per OS; each refuses to run anywhere else (and tells XP+ users to use WLU).

| File | Runs on |
|---|---|
| `WLU2-Setup-win95.exe` | Windows 95 (4.00, any OSR) |
| `WLU2-Setup-win98.exe` | Windows 98 (4.10.1998) |
| `WLU2-Setup-win98se.exe` | Windows 98 Second Edition (4.10.2222) |
| `WLU2-Setup-winme.exe` | Windows Me (4.90.3000) |
| `WLU2-Setup-winnt4.exe` | Windows NT 4.0 |
| `WLU2-Setup-win2000.exe` | Windows 2000 |

Not covered: Windows 3.x/NT 3.x (no Win32 baseline), XP and newer (use WLU).
Build: `make` (needs `mingw-w64`; output in `dist/`; `make tests` runs the portable tests).

## What it does
Same design as WLU, rebuilt for these systems:
1. **Hardening** – reversible registry mitigations per OS (AutoRun off, cached `.PWL` passwords off on 9x, anonymous enumeration restricted, SSL 2.0/PCT 1.0 off, Messenger/Remote Registry off on NT-family; `--strict` adds Windows Script Host off, NTLMv2-only, DCOM off). Originals are saved and restored by `uninstall`. `wlu2 status`, `--without <id>`.
2. **Micropatch engine** – byte-level patches in `patches\*.wlp`, applied only if the file's SHA-256 matches, the expected bytes are present and the result hash matches. Backed up and reversible. Windows 2000's `dllcache` copy is patched too.
3. **Hotfix installer** – `wlu2 updates` runs packages listed in `updates\manifest.txt` (SHA-256 optional, installer switches per line, never guessed).
4. **Signed feed** – every `.wlp` needs a valid Ed25519 signature (same key and tools as WLU: `tools/wlu-keygen.py`, `tools/wlu-sign.py`). Because of that the feed can use plain `http://`. `wlu2 feed-set <url>` stores the URL and adds a Run-key entry so it checks at every logon (there is no Task Scheduler on 95/98/Me/NT4). Needs WinInet (Internet Explorer 3 or newer).

## How it differs from WLU (platform realities)
- **No C runtime.** Windows 95 has no `msvcrt.dll`, so WLU2 is built freestanding (`-nostdlib`) for an i486 CPU, subsystem 4.0, and imports only `kernel32`, `advapi32` and `user32` functions that exist on Windows 95.
- **File replacement:** NT4/2000 rename the old file aside (or `MoveFileEx` at reboot). Win9x has no `MoveFileEx`, so if the file is in use the swap is queued in `WININIT.INI [rename]` with 8.3 names and happens at the next boot.
- Win9x has no ACLs, no services and no admin check; NT4/2000 need an administrator.

## Honest limits
- **Not run on real Windows or Wine** (none available while building). The portable core (SHA-256, patch engine, version detection, signatures) has unit tests; the Windows-specific code is compiled and import-checked only. Test every installer in a VM snapshot first.
- **No binary micropatches are shipped**, and none can be written without the exact binaries and a vulnerability analysis. The feed is the delivery mechanism.
- Registry values for SSL/PCT on NT4, Windows Me's handling of `WININIT.INI`, and NT4 service names rest on period documentation I could only partly confirm; `uninstall` reverts them.
- Windows 9x/NT4/2000 have been unsupported by Microsoft for many years and cannot run modern TLS. Do not expose them to untrusted networks; WLU2 reduces risk, it does not make them safe.
- The key in these builds is a development key. Generate your own before distributing.

## Feature updates (`wlu2 features`)
These systems only ever got service packs: Windows NT 4.0 SP6a and Windows 2000 SP4 (the final ones). `wlu2 features` shows your service pack and, if a newer one exists, runs the package from the `features\` folder using the manifest line you provide (same format as `updates`; switches are never guessed). Windows 95, 98, 98 SE and Me had no service packs; later releases are separate products and WLU2 does not automate an OS upgrade.
