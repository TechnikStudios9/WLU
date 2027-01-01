# Builds five separate 32-bit installers (they run on x86 and x64 Windows). Requires mingw-w64.
.DEFAULT_GOAL := all
CC      = i686-w64-mingw32-gcc
WINDRES = i686-w64-mingw32-windres
CFLAGS  = -O2 -Wall -Isrc/third_party -Isrc/gen -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -Isrc
LDFLAGS = -static -s -Wl,--subsystem,console:5.01 -Wl,--major-os-version,5 -Wl,--minor-os-version,1 -ladvapi32 -lole32 -loleaut32 -luuid
OUT = dist
TARGETS = xp vista win7 win8 win81 win11-21h2 win11-22h2 win11-23h2 win11-24h2 win10-1507 win10-1511 win10-1607 win10-1703 win10-1709 win10-1803 win10-1809 win10-1903 win10-1909 win10-2004 win10-20h2 win10-21h1 win10-21h2 server2003 server2003r2 server2008 server2008r2 server2012 server2012r2 server2016 server2019

src/gen/pubkey.h: keys/wlu-pub.hex tools/gen_pubkey.py
	@mkdir -p src/gen; python3 tools/gen_pubkey.py keys/wlu-pub.hex $@

all: tests $(foreach t,$(TARGETS),$(OUT)/WLU-Setup-$(t).exe)

$(OUT)/res.o: src/wlu.rc src/wlu.manifest
	@mkdir -p $(OUT); cd src && $(WINDRES) wlu.rc ../$(OUT)/res.o

define BUILD
$(OUT)/WLU-Setup-$(1).exe: src/wlu.c src/patchcore.c src/sigverify.c src/gen/pubkey.h $(OUT)/res.o
	$(CC) $(CFLAGS) -DWLU_TARGET_MASK=$(2) -DWLU_TARGET_NAME='$(3)' -DWLU_TARGET_ID='"$(1)"' src/wlu.c src/patchcore.c src/wlufeat.c src/wluedition.c src/wuupdate.c src/sigverify.c src/third_party/monocypher.c src/third_party/monocypher-ed25519.c $(OUT)/res.o -o $$@ $(LDFLAGS)
endef
$(eval $(call BUILD,xp,OSM_XP,"Windows XP"))
$(eval $(call BUILD,vista,OSM_VISTA,"Windows Vista"))
$(eval $(call BUILD,win7,OSM_W7,"Windows 7"))
$(eval $(call BUILD,win8,OSM_W8,"Windows 8"))
$(eval $(call BUILD,win81,OSM_W81,"Windows 8.1"))
$(eval $(call BUILD,win11-21h2,OSM_W11_21H2,"Windows 11 21H2"))
$(eval $(call BUILD,win11-22h2,OSM_W11_22H2,"Windows 11 22H2"))
$(eval $(call BUILD,win11-23h2,OSM_W11_23H2,"Windows 11 23H2"))
$(eval $(call BUILD,win11-24h2,OSM_W11_24H2,"Windows 11 24H2"))
$(eval $(call BUILD,win10-1507,OSM_W10_1507,"Windows 10 1507"))
$(eval $(call BUILD,win10-1511,OSM_W10_1511,"Windows 10 1511"))
$(eval $(call BUILD,win10-1607,OSM_W10_1607,"Windows 10 1607"))
$(eval $(call BUILD,win10-1703,OSM_W10_1703,"Windows 10 1703"))
$(eval $(call BUILD,win10-1709,OSM_W10_1709,"Windows 10 1709"))
$(eval $(call BUILD,win10-1803,OSM_W10_1803,"Windows 10 1803"))
$(eval $(call BUILD,win10-1809,OSM_W10_1809,"Windows 10 1809"))
$(eval $(call BUILD,win10-1903,OSM_W10_1903,"Windows 10 1903"))
$(eval $(call BUILD,win10-1909,OSM_W10_1909,"Windows 10 1909"))
$(eval $(call BUILD,win10-2004,OSM_W10_2004,"Windows 10 2004"))
$(eval $(call BUILD,win10-20h2,OSM_W10_20H2,"Windows 10 20H2"))
$(eval $(call BUILD,win10-21h1,OSM_W10_21H1,"Windows 10 21H1"))
$(eval $(call BUILD,win10-21h2,OSM_W10_21H2,"Windows 10 21H2"))
$(eval $(call BUILD,server2003,OSM_S2003,"Windows Server 2003"))
$(eval $(call BUILD,server2003r2,OSM_S2003R2,"Windows Server 2003 R2"))
$(eval $(call BUILD,server2008,OSM_S2008,"Windows Server 2008"))
$(eval $(call BUILD,server2008r2,OSM_S2008R2,"Windows Server 2008 R2"))
$(eval $(call BUILD,server2012,OSM_S2012,"Windows Server 2012"))
$(eval $(call BUILD,server2012r2,OSM_S2012R2,"Windows Server 2012 R2"))
$(eval $(call BUILD,server2016,OSM_S2016,"Windows Server 2016"))
$(eval $(call BUILD,server2019,OSM_S2019,"Windows Server 2019"))

tests:
	gcc -Wall -o $(OUT)/tpc tests/test_patchcore.c src/patchcore.c 2>/dev/null || (mkdir -p $(OUT) && gcc -o $(OUT)/tpc tests/test_patchcore.c src/patchcore.c)
	./$(OUT)/tpc
	gcc -Wall -o $(OUT)/tfeat tests/test_features.c src/wlufeat.c && ./$(OUT)/tfeat
	gcc -Wall -o $(OUT)/tedit tests/test_edition.c src/wluedition.c && ./$(OUT)/tedit
	gcc -Wall -Isrc -Itests -Isrc/third_party -Isrc/gen -o $(OUT)/tsig tests/test_sig.c src/sigverify.c src/third_party/monocypher.c src/third_party/monocypher-ed25519.c && ./$(OUT)/tsig
clean:
	rm -rf $(OUT)
.PHONY: all tests clean
