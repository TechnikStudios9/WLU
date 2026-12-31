# WLU patch server (Linux)

The Windows installers pull signed patches from a feed (`wlu feed-set http://your-server:8080`). This is that server.
It runs on Linux with Python 3 and the `cryptography` package; the test gate is a small C program built from the same engine the installers use.

```
make -C server                      # builds the test gate (patchcheck)
server/wlu-server.py --data /var/lib/wlu init
server/wlu-server.py --data /var/lib/wlu submit WLU-2027-0001 --original orig.dll --patched fixed.dll \
        --title "..." --os 2008r2 --arch x64 --file '%SystemRoot%\System32\x.dll'
server/wlu-server.py --data /var/lib/wlu test WLU-2027-0001      # must PASS before publish
server/wlu-server.py --data /var/lib/wlu publish WLU-2027-0001   # signs and adds to index.txt
server/wlu-server.py --data /var/lib/wlu serve --port 8080       # read-only static feed
```

## What "tested" means
`patchcheck` loads the patch with the real engine and requires: it parses; it refuses a different build; it turns the original into exactly the patched file; the result matches `sha256-after`; a second apply says "already applied"; reverting restores the original byte for byte. `publish` refuses a patch whose exact file has not passed. This proves the patch file is internally correct. It does **not** prove the fix is right or that Windows still works: that needs a human reading the vulnerability and a test on real machines.

## Bad patches and rebuilds
- `revoke ID --reason ...` removes the patch from the feed and adds it to the signed `revoked.txt` (with an increasing serial). Clients verify the signature, reject older serials (replay protection), **revert the patch and block it** on their next `autoupdate`/`feed`.
- `rebuild ID --patched fixed2.bin` builds revision `ID-r2` from the same original, runs the gate, publishes it, and only then revokes the old revision. If the rebuilt patch fails the gate the old one is left untouched.
- A rebuild needs a corrected patched file from a person: the server does not write fixes itself.

## Security notes
- The server holds the signing key (`signing-key.hex`, mode 600, refused otherwise). Anyone who gets it can push patches to every client: keep the host locked down, use a separate unprivileged account for `serve` (see `wlu-server.service`), and back the key up offline.
- The feed is read-only (POST/PUT/DELETE return 405), serves only `*.wlp`, `*.sig`, `index.txt`, `revoked.txt`, and has no directory listing.
- Plain HTTP is fine for the feed because every file is signed; put TLS in front if you like.
- Clients do not report back to the server (no telemetry). Revocations are decided by you.

`make -C server test` runs an end-to-end test on synthetic files.
