# WLU2: six separate 32-bit installers for Windows 95, 98, 98 SE, Me, NT 4.0 and 2000. Requires mingw-w64.
.DEFAULT_GOAL := all
CC = i686-w64-mingw32-gcc
OUT = dist
# i486, no SSE/MMX, no C runtime, subsystem/OS version 4.0 so Windows 95 will load it
CFLAGS = -Os -Wall -Wno-unused-function -march=i486 -mtune=generic -mno-sse -mno-mmx -mpreferred-stack-boundary=2 \
         -ffreestanding -fno-builtin -fno-asynchronous-unwind-tables -fno-stack-protector -fno-tree-loop-distribute-patterns \
         -D_WIN32_WINNT=0x0400 -DWINVER=0x0400 -Isrc -Isrc/third_party -Isrc/gen
LDFLAGS = -nostdlib -nostartfiles -static -s -Wl,-e,_wlu2_entry -Wl,--subsystem,console:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
          -Wl,--file-alignment,0x200 -Wl,--section-alignment,0x1000
LIBS = -lkernel32 -ladvapi32 -luser32 -lgcc
SRC = src/wlu2.c src/patchcore2.c src/sigverify.c src/mini.c src/third_party/monocypher.c src/third_party/monocypher-ed25519.c
TARGETS = win95 win98 win98se winme winnt4 win2000

src/gen/pubkey.h: keys/wlu-pub.hex tools/gen_pubkey.py
	@mkdir -p src/gen; python3 tools/gen_pubkey.py keys/wlu-pub.hex $@
all: tests $(foreach t,$(TARGETS),$(OUT)/WLU2-Setup-$(t).exe)

define BUILD
$(OUT)/WLU2-Setup-$(1).exe: $(SRC) src/gen/pubkey.h src/mini.h src/patchcore2.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -DWLU2_TARGET_MASK=$(2) -DWLU2_TARGET_NAME='$(3)' $(SRC) -o $$@ $(LDFLAGS) $(LIBS)
endef
$(eval $(call BUILD,win95,OSM_95,"Windows 95"))
$(eval $(call BUILD,win98,OSM_98,"Windows 98"))
$(eval $(call BUILD,win98se,OSM_98SE,"Windows 98 SE"))
$(eval $(call BUILD,winme,OSM_ME,"Windows Me"))
$(eval $(call BUILD,winnt4,OSM_NT4,"Windows NT 4.0"))
$(eval $(call BUILD,win2000,OSM_2000,"Windows 2000"))

tests: src/gen/pubkey.h
	@mkdir -p $(OUT)
	gcc -Wall -o $(OUT)/tpc tests/test_patchcore2.c src/patchcore2.c 2>/dev/null && ./$(OUT)/tpc
	gcc -Wall -Isrc -Isrc/third_party -Isrc/gen -Itests -o $(OUT)/tsig tests/test_sig.c src/sigverify.c src/third_party/monocypher.c src/third_party/monocypher-ed25519.c && ./$(OUT)/tsig
clean:
	rm -rf $(OUT) src/gen
.PHONY: all tests clean
