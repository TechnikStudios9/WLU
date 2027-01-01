# WLU – Windows Legacy Update (micropatcher)

Free, open tool for Windows **XP, Vista, 7, 8 and 8.1**. 22 separate installers, one per OS or Windows 11 version:

| File | Runs on |
|---|---|
| `WLU-Setup-xp.exe` | XP SP3 (x86), XP x64 |
| `WLU-Setup-vista.exe` | Vista (x86/x64) |
| `WLU-Setup-win7.exe` | 7 SP1 (x86/x64) |
| `WLU-Setup-win8.exe` | 8 (x86/x64) |
| `WLU-Setup-win81.exe` | 8.1 (x86/x64) |
| `WLU-Setup-win10-1507.exe` | Windows 10 1507 only (build 10240) |
| `WLU-Setup-win10-1511.exe` | Windows 10 1511 only (build 10586) |
| `WLU-Setup-win10-1607.exe` | Windows 10 1607 only (build 14393) |
| `WLU-Setup-win10-1703.exe` | Windows 10 1703 only (build 15063) |
| `WLU-Setup-win10-1709.exe` | Windows 10 1709 only (build 16299) |
| `WLU-Setup-win10-1803.exe` | Windows 10 1803 only (build 17134) |
| `WLU-Setup-win10-1809.exe` | Windows 10 1809 only (build 17763) |
| `WLU-Setup-win10-1903.exe` | Windows 10 1903 only (build 18362) |
| `WLU-Setup-win10-1909.exe` | Windows 10 1909 only (build 18363) |
| `WLU-Setup-win10-2004.exe` | Windows 10 2004 only (build 19041) |
| `WLU-Setup-win10-20h2.exe` | Windows 10 20H2 only (build 19042) |
| `WLU-Setup-win10-21h1.exe` | Windows 10 21H1 only (build 19043) |
| `WLU-Setup-win10-21h2.exe` | Windows 10 21H2 only (build 19044) |
| `WLU-Setup-win11-21h2.exe` | Windows 11 21H2 only (build 22000) |
| `WLU-Setup-win11-22h2.exe` | Windows 11 22H2 only (build 22621) |
| `WLU-Setup-win11-23h2.exe` | Windows 11 23H2 only (build 22631) |
| `WLU-Setup-win11-24h2.exe` | Windows 11 24H2 only (build 26100) |

Each refuses to run on any other Windows version. Build: `make` (needs `mingw-w64`; output in `dist/`).

## What it really does
1. **Hardening** – a reversible set of registry mitigations chosen per OS (SMBv1 off, SSL2/3 off, TLS 1.1/1.2 and
   WinHTTP on Win7, NLA for RDP, AutoRun off, LLMNR off, .NET strong crypto…). Original values are saved and restored by `uninstall`. `wlu status` shows state; `--without <id>` skips an item; `--strict` adds options that can break old peers.
2. **Micropatch engine** – applies byte-level patches defined in `patches\*.wlp`. A patch only applies if the target file's SHA-256 matches exactly, the expected bytes are present, and the result hash matches; the original is backed up and recorded, and `uninstall` restores it. On XP the `dllcache` copy is patched too (Windows File Protection).
3. **Official hotfix installer** – `wlu updates` installs Microsoft's own packages listed in `updates\<os>\manifest.txt` (`wusa` for .msu, `/quiet /norestart` for .exe), optionally verifying SHA-256 first. You download the files from the Microsoft Update Catalog; WLU does not fetch anything itself (XP/Vista cannot speak modern TLS, and WLU ships no URLs it could not verify).

## Delivering new patches (signed feed)
New micropatches are shipped the way 0patch-style services do it: as small `.wlp` files in a feed.
- **Every patch must be Ed25519-signed.** Installers only apply `.wlp` files whose `.wlp.sig` verifies against the public key compiled in (`keys/wlu-pub.hex`). Unsigned/tampered files are rejected (`--allow-unsigned` exists for local testing only). Because of this the feed can be served over plain `http://` (needed for XP/Vista, which can't do modern TLS) without trusting the network.
- Publisher workflow: `tools/wlu-keygen.py <private-key-path>` once (keep the private key offline; **generate your own key before distributing builds** – the key used for these builds is a development key), write a `.wlp` per vulnerability, then `tools/wlu-sign.py <key> <out-dir> *.wlp` and upload `<out-dir>` anywhere.
- User side: `wlu feed-set http://your.host/feed` (stores the URL and creates a daily 03:00 `WLU-Feed` scheduled task running `wlu autoupdate`), or one-off `wlu feed <url>` / `wlu autoupdate`.
- Not done: rollback/freshness protection (an attacker who can replay old signed files can only re-offer patches you signed), and in-memory hot-patching (patches change files on disk, then need a reboot).
- Crypto: [Monocypher](https://monocypher.com) (BSD-2/CC0) in `src/third_party/`.

## Honest limits
- **No binary micropatches are shipped yet, and I cannot write them without the target Microsoft binaries and a vulnerability analysis – the feed is the delivery mechanism, someone still has to author the patches.** Writing a correct one needs the exact Microsoft binary and a reverse-engineered vulnerability; `patches\example.wlp.disabled` is a template that is intentionally inert. The engine is real and unit-tested (`make tests`: SHA-256 vectors, apply/already/wrong-build/revert-on-bad-hash).
- **Not yet run on real Windows.** It was cross-compiled on Linux (no Windows or Wine available). Imports were checked against XP-era DLLs, but test in a VM before relying on it.
- File patching replaces the file by renaming the old one aside (`*.wlu-old`) and takes ownership from TrustedInstaller; `sfc /scannow` will undo patches. A reboot is needed to load patched DLLs.
- Hardening is not a substitute for Microsoft updates; Vista/XP cannot get TLS 1.2 from the OS at all.
- Windows 8 RTM is out of support; upgrading to 8.1 is the sensible path.

## Testing
- `make tests` – portable engine unit tests (run in CI anywhere).
- `tests/smoke-wine.sh` – loads each installer under Wine with the matching Windows version, checks OS gating,
  apply/status/uninstall and the `hash` command. **Written but not yet run successfully**: Wine 9.0 crashed
  while creating a prefix in the build container (before loading WLU), so this script is unverified.
- Real verification still needs a VM per OS (XP SP3, Vista, 7 SP1, 8, 8.1): take a snapshot, run
  `WLU-Setup-<os>.exe`, check `wlu status`, run `wlu uninstall`, confirm the registry values returned.


Not covered on purpose: Windows 10 22H2 (build 19045) and Windows 11 25H2 or newer. Windows 10/11 LTSB/LTSC, IoT and Server editions share builds with covered versions but are still supported by Microsoft, so every Windows 10/11 installer checks the edition (EditionID, ProductName, InstallationType, product type) and refuses them, with no override. Unreadable edition also refuses. `hash` and `uninstall` still work. Logic is in `src/wluedition.c` (unit-tested on the host, not on real Windows).

## Feature updates (`wlu features`)
`wlu features` maps the running build to Microsoft's next step (tested table in `src/wlufeat.c`, from Microsoft KB pages): XP SP3 (KB936929), Vista SP1 then SP2 (KB948465), 7 SP1 (KB976932), Windows 10 2004-21H2 to 22H2 via enablement package KB5015684 (1507-1909 need media), Windows 11 22H2 to 23H2 via KB5027397, 24H2 to 25H2 via KB5054156 (needs KB5064081+), and media upgrades otherwise.
`wlu features install` runs the recommended step from the `features\` folder (packages via `wusa`/`/quiet /norestart`, media via `setup.exe /auto upgrade /quiet /dynamicupdate disable`, `/eula accept` for Windows 11). `wlu features check --media <dir>` does a `/compat scanonly` scan. Checks: 20 GB free, confirmation prompt. Silent switches that Microsoft does not document (Vista SP2) are never guessed. WLU downloads nothing; you supply Microsoft's files.
Unverified: `/noreboot` is not used; the compatibility-scan exit code is printed raw. Not run on real Windows.

## Writing your own micropatches (no Microsoft packages)
`tools/wlu-mkpatch.py` builds a `.wlp` from two builds of one file: the untouched original and your edited copy of it (same length, in-place byte edits only). It records the SHA-256 of both, so WLU only patches the exact original build and verifies the result. Then sign it with `tools/wlu-sign.py` and publish it in your feed. The tool does not find vulnerabilities or write the fix for you: working out what to change in a binary is reverse engineering, and you must test every patch on a snapshot of a real machine. Verified on the host only with a synthetic file (apply, revert, already-applied); never against a real Windows binary.

## WLU Control Center
`controlcenter/` builds `dist/WLU-Control-Center.exe`, a small Win32 program (XP and newer, runs as administrator) that scans the PC for WLU/WLU2 installs (uninstall registry entries, `Program Files` folders on every fixed drive, and `WLU-Setup-*.exe` files next to it, in Downloads and on the Desktop) and acts as the update center: Status, Update now (`autoupdate`), Re-apply, Feature updates, Auto-update task info, Set feed, Install, Uninstall, Open folder. It never patches anything itself; it runs the wlu.exe/wlu2.exe it found, shows the output, and asks before every change. Feed URLs are restricted to plain http(s) characters before they reach a command line. Host-tested helpers only; the GUI has not been run on real Windows.

## Windows Server installers
`WLU-Setup-server2003/2003r2/2008/2008r2/2012/2012r2/2016/2019.exe` each run only on that server version (the OS is picked from the version number and the product type; the client installers refuse servers and the server installers refuse clients). Server 2008/2008 R2/2012/2012 R2 and 2016/2019 share hardening settings with Vista/7/8/8.1 and Windows 10 1607/1809 respectively. Server 2016 (to Jan 2027) and 2019 (to Jan 2029) are still supported by Microsoft. Not yet run on any real server.

WLU refuses 32-bit Windows Server editions (checked at run time; `uninstall` and `hash` still work), because only x64 servers are supported.

## Update & Security (patch server, system updates, revocation)
- `server/` is a Linux patch server: patches pass a test gate built on the installers' own engine before they can be published, are signed, and are served read-only. `revoke` and `rebuild` pull and replace a bad patch. See `server/README.md`; `make -C server test` runs an end-to-end test.
- Clients verify `revoked.txt` (signed, increasing serial), revert the listed patches and block them from coming back.
- `wlu system-update` (and `autoupdate --system`, `feed-set <url> --system`) really updates Windows: it searches, downloads and installs through the **Windows Update Agent COM API** (the interface Windows Update itself uses) and prints Windows' own per-update and overall result codes, including whether a restart is needed. If the agent is missing or the search/download fails it says so and reports failure instead of claiming success. It then runs `winget upgrade --all` if winget exists (winget often cannot run from a background/SYSTEM task). `wlu wu-list` only lists pending updates; `wlu patch-list` lists WLU's own patches (available / applied / revoked / not for this PC). WLU does not inject its patches into Windows Update: Microsoft's updates come from Microsoft, WLU's from your server.
- WLU Control Center shows both: **WLU patches** (`patch-list`), **Windows updates** (`wu-list`) and **Install Windows updates** (`system-update`). Not yet run on real Windows.
