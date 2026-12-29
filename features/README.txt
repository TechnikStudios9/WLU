Put Microsoft service pack packages here (Windows NT 4.0 SP6a, Windows 2000 SP4), plus a manifest.txt line per package:
  <id> <file name> <sha256 or -> [silent switches documented for that package]
WLU2 never guesses switches. Then run:  wlu2 features install
