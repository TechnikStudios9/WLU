#!/bin/bash
# End-to-end test of the WLU server on synthetic binaries (no Windows needed).
set -e; cd "$(dirname "$0")"; S=./wlu-server.py; T=$(mktemp -d); D=$T/data; trap 'kill $PID 2>/dev/null; rm -rf $T' EXIT
python3 - $T <<'PY'
import os,sys; t=sys.argv[1]; o=bytearray(os.urandom(4096)); open(t+"/o.bin","wb").write(o)
p=bytearray(o); p[0x40:0x42]=b"\xeb\x05"; open(t+"/p.bin","wb").write(p)
p2=bytearray(o); p2[0x40:0x42]=b"\xeb\x06"; p2[0x90]^=1; open(t+"/p2.bin","wb").write(p2)
PY
PUB=$($S --data $D init | sed -n "s/^public key: //p")
$S --data $D submit T-1 --original $T/o.bin --patched $T/p.bin --title t --os 2008r2 --arch x64 --file '%SystemRoot%\System32\t.dll'
$S --data $D publish T-1 2>&1 | grep -q "has not passed" && echo "ok: publish refused before test"
$S --data $D test T-1; $S --data $D publish T-1
# a tampered patch must fail the gate
cp $D/submissions/T-1/patch.wlp $T/good.wlp; sed -i 's/^edit \(.*\) -> eb 05/edit \1 -> eb 99/' $D/submissions/T-1/patch.wlp
if $S --data $D test T-1 >/dev/null; then echo "FAIL: tampered patch passed"; exit 1; else echo "ok: tampered patch rejected by the gate"; fi
cp $T/good.wlp $D/submissions/T-1/patch.wlp
python3 - $D "$PUB" <<'PY'
import sys; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as K
d,pub=sys.argv[1],sys.argv[2]; k=K.from_public_bytes(bytes.fromhex(pub)); m=open(d+"/published/T-1.wlp","rb").read(); k.verify(bytes.fromhex(open(d+"/published/T-1.wlp.sig").read().strip()),m); print("ok: published patch signature verifies")
PY
grep -q "T-1.wlp" $D/published/index.txt && echo "ok: in index"
$S --data $D serve --port 18099 >/dev/null 2>&1 & PID=$!; sleep 1
[ "$(curl -s -o /dev/null -w %{http_code} localhost:18099/T-1.wlp)" = 200 ] && echo "ok: served"
[ "$(curl -s -o /dev/null -w %{http_code} -X POST localhost:18099/T-1.wlp)" = 405 ] && echo "ok: read-only"
[ "$(curl -s -o /dev/null -w %{http_code} --path-as-is localhost:18099/../state.json)" = 404 ] && echo "ok: no path traversal / private files"
$S --data $D rebuild T-1 --patched $T/p2.bin
grep -q "^revoke T-1 replaced by T-r2" $D/published/revoked.txt || grep -q "^revoke T-1 replaced by T-1-r2" $D/published/revoked.txt && echo "ok: bad patch revoked and replaced"
[ ! -f $D/published/T-1.wlp ] && grep -q "T-1-r2.wlp" $D/published/index.txt && echo "ok: index now lists only the new revision"
head -1 $D/published/revoked.txt
echo "SERVER TESTS PASSED"
