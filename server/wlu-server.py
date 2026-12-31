#!/usr/bin/env python3
"""WLU patch server (Linux). Stdlib + 'cryptography'. Patches are TESTED before they can be published,
published only signed, served read-only, and bad ones are revoked (clients revert them) and rebuilt as a new revision.

  wlu-server.py --data DIR init
  wlu-server.py --data DIR submit ID --original F --patched F --title T --os 8 --arch x64 --file '%SystemRoot%\\System32\\x.dll'
  wlu-server.py --data DIR test ID          # runs the C engine gate (needs `make -C server`)
  wlu-server.py --data DIR publish ID       # refuses unless the current files passed `test`
  wlu-server.py --data DIR revoke ID --reason TEXT
  wlu-server.py --data DIR rebuild ID --patched NEWFILE [--title T]   # new revision ID-rN: test, publish, revoke old
  wlu-server.py --data DIR list
  wlu-server.py --data DIR serve [--port 8080] [--bind 0.0.0.0]
"""
import argparse, hashlib, http.server, json, os, re, subprocess, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
IDRE = re.compile(r"^[A-Za-z0-9._-]{1,63}$")
def sha(b): return hashlib.sha256(b).hexdigest()
def rd(p, mode="rb"):
    with open(p, mode) as f: return f.read()
def wr(p, data):
    tmp = p + ".tmp"
    with open(tmp, "wb" if isinstance(data, bytes) else "w") as f: f.write(data)
    os.replace(tmp, p)

class Store:
    def __init__(s, root):
        s.root = os.path.abspath(root); s.sub = os.path.join(s.root, "submissions"); s.pub = os.path.join(s.root, "published")
        s.keyf = os.path.join(s.root, "signing-key.hex"); s.statef = os.path.join(s.root, "state.json")
    def init(s):
        for d in (s.sub, s.pub): os.makedirs(d, exist_ok=True)
        if not os.path.exists(s.keyf):
            fd = os.open(s.keyf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f: f.write(os.urandom(32).hex() + "\n")
            print("created signing key (mode 600). Put its public half into the Windows builds: keys/wlu-pub.hex")
        if not os.path.exists(s.statef): s.save({"serial": 0, "patches": {}})
        print("public key:", s.pubhex())
    def key(s):
        if oct(os.stat(s.keyf).st_mode & 0o777) != "0o600": sys.exit("refusing to use a signing key that is not mode 600")
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(rd(s.keyf, "r").strip()))
    def pubhex(s):
        from cryptography.hazmat.primitives import serialization as S
        return s.key().public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw).hex()
    def load(s): return json.loads(rd(s.statef, "r"))
    def save(s, st): wr(s.statef, json.dumps(st, indent=1))
    def sign_write(s, name, data):
        wr(os.path.join(s.pub, name), data); wr(os.path.join(s.pub, name + ".sig"), s.key().sign(data if isinstance(data, bytes) else data.encode()).hex() + "\n")

def build_wlp(pid, title, osn, arch, fil, orig, patched):
    if len(orig) != len(patched): sys.exit("error: original and patched must be the same length")
    if orig == patched: sys.exit("error: files are identical")
    runs, i = [], 0
    while i < len(orig):
        if orig[i] != patched[i]:
            j = i
            while j < len(orig) and (orig[j] != patched[j] or (j + 1 < len(orig) and orig[j + 1] != patched[j + 1] and j - i < 14)): j += 1
            runs.append((i, j)); i = j
        else: i += 1
    if len(runs) > 16: sys.exit("error: %d edit runs; the engine allows 16" % len(runs))
    hx = lambda b: " ".join("%02x" % x for x in b)
    out = ["patch " + pid, "title " + title, "os " + osn, "arch " + arch, "file " + fil, "sha256-before " + sha(orig), "sha256-after " + sha(patched)]
    out += ["edit %x %s -> %s" % (a, hx(orig[a:b]), hx(patched[a:b])) for a, b in runs]
    return "\n".join(out + ["end", ""])

def cmd_submit(st, a):
    if not IDRE.match(a.id): sys.exit("bad id")
    d = os.path.join(st.sub, a.id)
    if os.path.exists(d): sys.exit("submission exists: " + a.id)
    os.makedirs(d); o, p = rd(a.original), rd(a.patched)
    wr(os.path.join(d, "original.bin"), o); wr(os.path.join(d, "patched.bin"), p)
    wr(os.path.join(d, "patch.wlp"), build_wlp(a.id, a.title, a.os, a.arch, a.file, o, p))
    wr(os.path.join(d, "meta.json"), json.dumps({"id": a.id, "title": a.title, "os": a.os, "arch": a.arch, "file": a.file}))
    s = st.load(); s["patches"][a.id] = {"state": "submitted", "tested": None}; st.save(s); print("submitted", a.id)

def cmd_test(st, a):
    d = os.path.join(st.sub, a.id); chk = os.path.join(HERE, "patchcheck")
    if not os.path.exists(chk): sys.exit("build the checker first: make -C server")
    r = subprocess.run([chk, os.path.join(d, "patch.wlp"), os.path.join(d, "original.bin"), os.path.join(d, "patched.bin")], capture_output=True, text=True)
    print(r.stdout.strip()); s = st.load()
    s["patches"][a.id]["tested"] = sha(rd(os.path.join(d, "patch.wlp"))) if r.returncode == 0 else None
    s["patches"][a.id]["state"] = "tested" if r.returncode == 0 else "failed"; st.save(s); return r.returncode

def reindex(st, s):
    lines = ["# WLU feed - generated"]
    for pid, p in sorted(s["patches"].items()):
        if p["state"] == "published": lines.append("%s.wlp %s" % (pid, p["sha"]))
    wr(os.path.join(st.pub, "index.txt"), "\n".join(lines) + "\n")

def cmd_publish(st, a):
    s = st.load(); p = s["patches"].get(a.id)
    if not p: sys.exit("unknown patch")
    w = rd(os.path.join(st.sub, a.id, "patch.wlp"))
    if p.get("tested") != sha(w): sys.exit("refusing to publish: this exact patch file has not passed `test`")
    st.sign_write(a.id + ".wlp", w); p["state"] = "published"; p["sha"] = sha(w); p["published"] = int(time.time())
    reindex(st, s); st.save(s); print("published", a.id)

def write_revoked(st, s):
    s["serial"] += 1
    lines = ["serial %d" % s["serial"]] + ["revoke %s %s" % (k, v.get("reason", "").replace("\n", " ")) for k, v in sorted(s["patches"].items()) if v["state"] == "revoked"]
    st.sign_write("revoked.txt", "\n".join(lines) + "\n")

def do_revoke(st, s, pid, reason):
    p = s["patches"].get(pid)
    if not p: sys.exit("unknown patch")
    p["state"] = "revoked"; p["reason"] = reason
    for ext in (".wlp", ".wlp.sig"):
        try: os.remove(os.path.join(st.pub, pid + ext))
        except FileNotFoundError: pass
    reindex(st, s); write_revoked(st, s)

def cmd_revoke(st, a):
    s = st.load(); do_revoke(st, s, a.id, a.reason or "revoked by server"); st.save(s); print("revoked", a.id, "(serial %d)" % s["serial"])

def cmd_rebuild(st, a):
    s = st.load(); old = s["patches"].get(a.id)
    if not old: sys.exit("unknown patch")
    m = json.loads(rd(os.path.join(st.sub, a.id, "meta.json"), "r")); base = re.sub(r"-r\d+$", "", a.id)
    n = 2
    while (base + "-r%d" % n) in s["patches"]: n += 1
    nid = "%s-r%d" % (base, n); od = os.path.join(st.sub, a.id)
    ns = argparse.Namespace(id=nid, original=os.path.join(od, "original.bin"), patched=a.patched, title=a.title or m["title"], os=m["os"], arch=m["arch"], file=m["file"])
    cmd_submit(st, ns)
    if cmd_test(st, argparse.Namespace(id=nid)) != 0: sys.exit("rebuilt patch failed the test gate; the old patch was NOT touched")
    cmd_publish(st, argparse.Namespace(id=nid)); s = st.load()
    do_revoke(st, s, a.id, "replaced by %s" % nid); st.save(s); print("rebuilt %s -> %s; old revision revoked" % (a.id, nid))

class H(http.server.BaseHTTPRequestHandler):
    root = None
    server_version = "WLU-server"
    def do_GET(s):
        name = s.path.split("?")[0].lstrip("/")
        if name == "health": return s.out(200, b"ok\n", "text/plain")
        if not re.match(r"^[A-Za-z0-9._-]{1,100}$", name) or not (name.endswith((".wlp", ".sig")) or name in ("index.txt", "revoked.txt")):
            return s.out(404, b"not found\n", "text/plain")
        p = os.path.join(s.root, name)
        if not os.path.isfile(p): return s.out(404, b"not found\n", "text/plain")
        s.out(200, rd(p), "text/plain")
    def out(s, code, body, ct):
        s.send_response(code); s.send_header("Content-Type", ct); s.send_header("Content-Length", str(len(body))); s.send_header("Cache-Control", "no-cache")
        s.send_header("X-Content-Type-Options", "nosniff"); s.end_headers(); s.wfile.write(body)
    do_POST = do_PUT = do_DELETE = lambda s: s.out(405, b"read-only\n", "text/plain")
    def log_message(s, f, *a): sys.stderr.write("%s %s\n" % (s.address_string(), f % a))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument("--data", required=True)
    sp = ap.add_subparsers(dest="cmd", required=True); sp.add_parser("init"); sp.add_parser("list")
    x = sp.add_parser("submit"); x.add_argument("id")
    for k in ("original", "patched", "title", "os", "arch", "file"): x.add_argument("--" + k, required=True)
    for c in ("test", "publish"): sp.add_parser(c).add_argument("id")
    x = sp.add_parser("revoke"); x.add_argument("id"); x.add_argument("--reason", default="")
    x = sp.add_parser("rebuild"); x.add_argument("id"); x.add_argument("--patched", required=True); x.add_argument("--title")
    x = sp.add_parser("serve"); x.add_argument("--port", type=int, default=8080); x.add_argument("--bind", default="127.0.0.1")
    a = ap.parse_args(); st = Store(a.data)
    if a.cmd == "init": return st.init()
    if not os.path.exists(st.statef): sys.exit("run init first")
    if a.cmd == "submit": cmd_submit(st, a)
    elif a.cmd == "test": sys.exit(cmd_test(st, a))
    elif a.cmd == "publish": cmd_publish(st, a)
    elif a.cmd == "revoke": cmd_revoke(st, a)
    elif a.cmd == "rebuild": cmd_rebuild(st, a)
    elif a.cmd == "list":
        for k, v in sorted(st.load()["patches"].items()): print("%-28s %s" % (k, v["state"]))
    elif a.cmd == "serve":
        H.root = st.pub; srv = http.server.ThreadingHTTPServer((a.bind, a.port), H); print("serving %s on %s:%d (read-only)" % (st.pub, a.bind, a.port)); srv.serve_forever()
main()
