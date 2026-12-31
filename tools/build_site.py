#!/usr/bin/env python3
"""Builds site/ (index.html + the five installers) from dist/. Sizes and SHA-256 come from the real files."""
import hashlib, os, shutil, html
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
dist, site = os.path.join(root, "dist"), os.path.join(root, "site")
OS = [("xp", "Windows XP", "SP3, 32-bit and x64 Edition", "5.1"), ("vista", "Windows Vista", "32-bit and 64-bit", "6.0"),
      ("win7", "Windows 7", "SP1, 32-bit and 64-bit", "6.1"), ("win8", "Windows 8", "32-bit and 64-bit", "6.2"),
      ("win81", "Windows 8.1", "32-bit and 64-bit", "6.3")]
W11 = [("win11-21h2", "Windows 11 version 21H2", "Build 22000", "64-bit (x64 and ARM64)"), ("win11-22h2", "Windows 11 version 22H2", "Build 22621", "64-bit (x64 and ARM64)"),
       ("win11-23h2", "Windows 11 version 23H2", "Build 22631", "64-bit (x64 and ARM64)"),
       ("win11-24h2", "Windows 11 version 24H2", "Build 26100", "64-bit (x64 and ARM64)")]
W10 = [
    ("win10-1507", "Windows 10 version 1507 (July 2015)", "Build 10240, 32-bit and 64-bit"),
    ("win10-1511", "Windows 10 version 1511 (November Update)", "Build 10586, 32-bit and 64-bit"),
    ("win10-1607", "Windows 10 version 1607 (Anniversary Update)", "Build 14393, 32-bit and 64-bit"),
    ("win10-1703", "Windows 10 version 1703 (Creators Update)", "Build 15063, 32-bit and 64-bit"),
    ("win10-1709", "Windows 10 version 1709 (Fall Creators Update)", "Build 16299, 32-bit and 64-bit"),
    ("win10-1803", "Windows 10 version 1803 (April 2018 Update)", "Build 17134, 32-bit and 64-bit"),
    ("win10-1809", "Windows 10 version 1809 (October 2018 Update)", "Build 17763, 32-bit and 64-bit"),
    ("win10-1903", "Windows 10 version 1903 (May 2019 Update)", "Build 18362, 32-bit and 64-bit"),
    ("win10-1909", "Windows 10 version 1909 (November 2019 Update)", "Build 18363, 32-bit and 64-bit"),
    ("win10-2004", "Windows 10 version 2004 (May 2020 Update)", "Build 19041, 32-bit and 64-bit"),
    ("win10-20h2", "Windows 10 version 20H2", "Build 19042, 32-bit and 64-bit"),
    ("win10-21h1", "Windows 10 version 21H1", "Build 19043, 32-bit and 64-bit"),
    ("win10-21h2", "Windows 10 version 21H2", "Build 19044, 32-bit and 64-bit")]
W2 = [("win95", "Windows 95", "All releases including OSR2, 32-bit"), ("win98", "Windows 98", "First Edition (4.10.1998)"),
      ("win98se", "Windows 98 Second Edition", "Build 4.10.2222"), ("winme", "Windows Me", "Millennium Edition (4.90.3000)"),
      ("winnt4", "Windows NT 4.0", "Workstation and Server, 32-bit x86"), ("win2000", "Windows 2000", "Professional and Server, 32-bit x86")]
SRV = [("server2003", "Windows Server 2003", "64-bit editions only (x64)"), ("server2003r2", "Windows Server 2003 R2", "64-bit editions only (x64)"),
       ("server2008", "Windows Server 2008", "64-bit editions only, Service Pack 1 or 2"), ("server2008r2", "Windows Server 2008 R2", "64-bit"),
       ("server2012", "Windows Server 2012", "64-bit"), ("server2012r2", "Windows Server 2012 R2", "64-bit"),
       ("server2016", "Windows Server 2016", "Build 14393, 64-bit. Microsoft support runs to January 2027"),
       ("server2019", "Windows Server 2019", "Build 17763, 64-bit. Microsoft support runs to January 2029")]
W2DIR = os.path.join(root, "..", "WLU2", "dist")
shutil.rmtree(site, ignore_errors=True); os.makedirs(site)
def row(key, name, sub, fn, kb, sha):
    return ('<tr id="row-%s"><td><strong>%s</strong><span class="sub">%s</span></td><td class="mono">%s<br><span class="sub">%s</span></td>'
            '<td class="mono hash">%s</td><td><a class="btn" href="%s" download>Download</a></td></tr>' % (key, html.escape(name), html.escape(sub), fn, kb, sha, fn))
def info(key):
    fn = "WLU-Setup-%s.exe" % key; src = os.path.join(dist, fn); data = open(src, "rb").read(); shutil.copyfile(src, os.path.join(site, fn))
    return fn, "%.0f KB" % (len(data) / 1024.0), hashlib.sha256(data).hexdigest()
rows, rows11, rows10, rows2, rowsS, meta = [], [], [], [], [], []
for key, name, sub, nt in OS:
    fn, kb, sha = info(key); meta.append((key, name, fn, nt)); rows.append(row(key, name, sub, fn, kb, sha))
for key, name, sub in W10:
    fn, kb, sha = info(key); rows10.append(row(key, name, sub, fn, kb, sha))
for key, name, sub in W2:
    fn = "WLU2-Setup-%s.exe" % key; src = os.path.join(W2DIR, fn); data = open(src, "rb").read(); shutil.copyfile(src, os.path.join(site, fn))
    rows2.append(row("wlu2-" + key, name, sub, fn, "%.0f KB" % (len(data) / 1024.0), hashlib.sha256(data).hexdigest()))
for key, name, sub in SRV:
    fn, kb, sha = info(key); rowsS.append(row(key, name, sub, fn, kb, sha))
for key, name, build, arch in W11:
    fn, kb, sha = info(key); rows11.append(row(key, name, build + ", " + arch, fn, kb, sha))
js_map = ",".join('"%s":["%s","%s","%s"]' % (nt, key, name, fn) for key, name, fn, nt in meta)
page = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "site_template.html")).read()
cc = open(os.path.join(dist, "WLU-Control-Center.exe"), "rb").read(); shutil.copyfile(os.path.join(dist, "WLU-Control-Center.exe"), os.path.join(site, "WLU-Control-Center.exe"))
page = page.replace("@@ROWSS@@", "\n".join(rowsS))
page = page.replace("@@CCKB@@", "%.0f KB" % (len(cc) / 1024.0)).replace("@@CCSHA@@", hashlib.sha256(cc).hexdigest())
page = page.replace("@@ROWS@@", "\n".join(rows)).replace("@@ROWS2@@", "\n".join(rows2)).replace("@@ROWS10@@", "\n".join(rows10)).replace("@@ROWS11@@", "\n".join(rows11)).replace("@@MAP@@", js_map)
open(os.path.join(site, "index.html"), "w").write(page)
print("site/ built with", len(rows) + len(rows11) + len(rows10) + len(rows2) + len(rowsS), "installers")
