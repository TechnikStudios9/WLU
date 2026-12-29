#!/bin/bash
# Authenticode-sign every installer. Usage: tools/sign-exes.sh <dir>...   (key lives outside the project)
K=${WLU_CODESIGN_DIR:-/home/user/WLU-signing-key}
for d in "$@"; do for f in "$d"/*.exe; do
  osslsigncode verify -in "$f" >/dev/null 2>&1 && [ -z "$FORCE" ] && { echo "already signed: $f"; continue; }
  osslsigncode sign -certs $K/codesign.crt -key $K/codesign.key -h sha256 -n "WLU" -i "https://claude.ai" -in "$f" -out "$f.tmp" >/dev/null && mv "$f.tmp" "$f" && echo "signed: $f" || { rm -f "$f.tmp"; echo "FAILED: $f"; exit 1; }
done; done
