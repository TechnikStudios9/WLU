#!/bin/bash
# Smoke test: runs the built installers under Wine (32-bit prefix, spoofed Windows version per target).
# Wine is not real Windows: this checks that the exes load, detect the OS, gate on it, apply/revert registry
# tweaks and hash files. It does NOT prove behaviour on real XP/7/8.1 (use a VM for that; see README).
set -u
cd "$(dirname "$0")/.."
export WINEARCH=win32 WINEPREFIX="${WINEPREFIX:-$PWD/dist/wineprefix}" WINEDEBUG=-all
pass=0; fail=0
ok(){ echo "PASS $1"; pass=$((pass+1)); }
bad(){ echo "FAIL $1"; fail=$((fail+1)); }
wine wineboot -i >/dev/null 2>&1
declare -A VER=( [xp]=winxp [vista]=vista [win7]=win7 [win8]=win8 [win81]=win81 )
for t in xp vista win7 win8 win81; do
  exe="dist/WLU-Setup-$t.exe"; [ -f "$exe" ] || { bad "$t: missing exe"; continue; }
  winecfg_ver="${VER[$t]}"
  WINEPREFIX="$WINEPREFIX" wine winecfg -v "$winecfg_ver" >/dev/null 2>&1
  out=$(wine "$exe" status 2>&1)
  echo "$out" | grep -q "for Windows" && ok "$t: runs on emulated $winecfg_ver" || { bad "$t: did not run"; echo "$out"; continue; }
  echo "$out" | grep -q "only" && bad "$t: OS gate rejected matching OS" || ok "$t: OS gate accepts matching OS"
  # wrong-OS gate: pick a different installer
  other=win7; [ "$t" = win7 ] && other=win8
  wine "dist/WLU-Setup-$other.exe" status 2>&1 | grep -q "only" && ok "$t: other installer ($other) refuses this OS" || bad "$t: other installer did not refuse"
  wine "$exe" apply --yes >/dev/null 2>&1; a=$(wine "$exe" status 2>&1)
  echo "$a" | grep -q "APPLIED" && ok "$t: hardening applied" || bad "$t: nothing applied"
  wine "$exe" uninstall --yes >/dev/null 2>&1; r=$(wine "$exe" status 2>&1)
  echo "$r" | grep -q "APPLIED" && bad "$t: uninstall left tweaks (note: items already at target value before WLU stay APPLIED)" || ok "$t: uninstall reverted"
done
printf "abc\n" > dist/hashtest.txt   # sha256("abc\n")
wine dist/WLU-Setup-win7.exe hash "$(winepath -w "$(realpath dist/hashtest.txt)")" 2>&1 | grep -qi "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb" && ok "hash command correct" || bad "hash command"
echo "passed=$pass failed=$fail"; [ $fail -eq 0 ]
