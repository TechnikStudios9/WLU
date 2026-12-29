CC=i686-w64-mingw32-gcc
WINDRES=i686-w64-mingw32-windres
all: test ../dist/WLU-Control-Center.exe
test:
	gcc -Wall -o /tmp/tcc_test test_cc.c && /tmp/tcc_test
../dist/WLU-Control-Center.exe: wlucc.c ccutil.h wlucc.rc wlucc.manifest
	$(WINDRES) wlucc.rc wlucc_res.o
	$(CC) -O2 -Wall -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 wlucc.c wlucc_res.o -o $@ -static -s -mwindows -Wl,--subsystem,windows:5.01 -Wl,--major-os-version,5 -Wl,--minor-os-version,1 -ladvapi32 -lshell32 -luser32 -lgdi32
	rm -f wlucc_res.o
