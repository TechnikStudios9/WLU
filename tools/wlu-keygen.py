#!/usr/bin/env python3
"""Generate an Ed25519 signing key for your WLU patch feed.
Public key  -> keys/wlu-pub.hex   (compiled into the installers; safe to publish)
Private key -> the path you give  (KEEP SECRET, never put it in the repo or on the feed server)."""
import sys, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as S
if len(sys.argv) != 2: sys.exit("usage: wlu-keygen.py <private-key-output-path>")
if os.path.exists(sys.argv[1]): sys.exit("refusing to overwrite " + sys.argv[1])
k = Ed25519PrivateKey.generate()
raw = k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
pub = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, raw.hex().encode() + b"\n"); os.close(fd)
os.makedirs(os.path.join(os.path.dirname(__file__), "..", "keys"), exist_ok=True)
open(os.path.join(os.path.dirname(__file__), "..", "keys", "wlu-pub.hex"), "w").write(pub.hex() + "\n")
print("public key:", pub.hex()); print("private key written to", sys.argv[1], "- back it up and keep it offline")
