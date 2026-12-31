# Builds the server's test gate from the same engine the Windows installers use.
patchcheck: patchcheck.c ../src/patchcore.c ../src/patchcore.h
	gcc -O2 -Wall -I../src -o $@ patchcheck.c ../src/patchcore.c
.PHONY: test
test: patchcheck
	./test_server.sh
