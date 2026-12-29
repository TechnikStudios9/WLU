#!/usr/bin/env python3
import sys
h = open(sys.argv[1]).read().strip(); assert len(h) == 64
open(sys.argv[2], "w").write("/* generated from keys/wlu-pub.hex - do not edit */\nstatic const unsigned char WLU_PUBKEY[32] = {" +
    ",".join("0x" + h[i:i+2] for i in range(0, 64, 2)) + "};\n")
