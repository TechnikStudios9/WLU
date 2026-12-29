#!/usr/bin/env python3
"""Sign patch definitions and build a feed.  usage: wlu-sign.py <private-key-file> <out-dir> <patch.wlp>...
Writes <out-dir>/<name>.wlp, <name>.wlp.sig and index.txt ("<name>.wlp <sha256>") ready to upload anywhere
(plain HTTP is fine: trust comes from the signature, not the transport)."""
import sys, os, hashlib, shutil
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
if len(sys.argv) < 4: sys.exit(__doc__)
key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(sys.argv[1]).read().strip()))
out = sys.argv[2]; os.makedirs(out, exist_ok=True); idx = []
for p in sys.argv[3:]:
    data = open(p, "rb").read(); name = os.path.basename(p)
    if not name.endswith(".wlp"): sys.exit("patch files must end in .wlp: " + name)
    shutil.copyfile(p, os.path.join(out, name))
    open(os.path.join(out, name + ".sig"), "w").write(key.sign(data).hex() + "\n")
    idx.append("%s %s" % (name, hashlib.sha256(data).hexdigest()))
open(os.path.join(out, "index.txt"), "w").write("\n".join(idx) + "\n")
print("signed", len(idx), "patch(es) into", out)
