# ShareBridge 1.0: one source, two builds.
#   make            -> ShareBridge-switch1.nro (libnx, Atmosphere)
#   make switch2    -> ShareBridge-switch2.nro (libounce, kaiHEN)
#   make both       -> both
#   make test       -> PC tests (relay link, relay, PC side)
#   make release    -> release/ShareBridge-1.0/ (SD folders, PC server, README) + zips against relay_server.py
VERSION := 1.0
DEVKITPRO ?= /opt/devkitpro
export DEVKITPRO
CC      := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-gcc
COMMON  := -std=gnu11 -O2 -g -Wall -Wextra -Wno-missing-field-initializers -Wno-format-truncation \
           -ffunction-sections -fdata-sections -D__SWITCH__
include $(DEVKITPRO)/libounce/switch2_cpu.mk

S1_ARCH := -march=armv8-a+crc+crypto -mtune=cortex-a57 -mtp=soft -fPIE
S2_ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
# zlib (game names that newer games store compressed); the portlibs build is
# plain AArch64 code, used by both builds.
ZLIB    := $(DEVKITPRO)/portlibs/switch
S2LIBS  := $(DEVKITPRO)/portlibs/switch2
SRC     := source/main.c source/link.c source/patch_version.c
HDR     := source/link.h source/patch_version.h

all: ShareBridge-switch1.nro
switch2: ShareBridge-switch2.nro
both: ShareBridge-switch1.nro ShareBridge-switch2.nro

build/s1.elf: $(SRC) $(HDR) Makefile
	mkdir -p build
	$(CC) $(COMMON) $(S1_ARCH) -I$(DEVKITPRO)/libnx/include -I$(ZLIB)/include $(SRC) \
	  -specs=$(DEVKITPRO)/libnx/switch.specs -Wl,--gc-sections -L$(ZLIB)/lib -lz -L$(DEVKITPRO)/libnx/lib -lnx -o $@

build/s2.elf: $(SRC) $(HDR) Makefile
	mkdir -p build
	$(CC) $(COMMON) -D__SWITCH2__ $(S2_ARCH) -I$(DEVKITPRO)/libounce/include -I$(S2LIBS)/include -I$(ZLIB)/include $(SRC) \
	  -specs=$(DEVKITPRO)/libounce/switch.specs -Wl,--gc-sections -Wl,--wrap=smGetServiceWrapper \
	  -L$(S2LIBS)/lib -L$(ZLIB)/lib -L$(DEVKITPRO)/libounce/lib -lkaihen -lz -lnx -o $@

build/sb.nacp: Makefile
	mkdir -p build
	$(DEVKITPRO)/tools/bin/nacptool --create "ShareBridge" "Cristonimus" "$(VERSION)" $@

ShareBridge-switch1.nro: build/s1.elf build/sb.nacp
	$(DEVKITPRO)/tools/bin/elf2nro $< $@ --nacp=build/sb.nacp

ShareBridge-switch2.nro: build/s2.elf build/sb.nacp
	$(DEVKITPRO)/tools/bin/elf2nro $< $@ --nacp=build/sb.nacp

build/host_test: tests/host_test.c source/link.c $(HDR) Makefile
	mkdir -p build
	cc -std=gnu11 -O2 -g -Wall -Wextra -Wno-missing-field-initializers -Isource \
	  tests/host_test.c source/link.c -lpthread -o $@

build/patch_version_test: tests/patch_version_test.c source/patch_version.c source/patch_version.h tests/fakes/switch.h Makefile
	mkdir -p build
	cc -std=gnu11 -O2 -g -Wall -Wextra -Werror -Itests/fakes -Isource \
	  tests/patch_version_test.c source/patch_version.c -o $@

test: build/host_test build/patch_version_test
	./build/patch_version_test
	sh tests/run_tests.sh

REL := release/ShareBridge-$(VERSION)
release: both
	rm -rf release
	mkdir -p "$(REL)/SD card (Switch 1)/switch/ShareBridge" "$(REL)/SD card (Switch 2)/switch/ShareBridge" "$(REL)/PC"
	cp ShareBridge-switch1.nro "$(REL)/SD card (Switch 1)/switch/ShareBridge/ShareBridge.nro"
	cp ShareBridge-switch2.nro "$(REL)/SD card (Switch 2)/switch/ShareBridge/ShareBridge.nro"
	cp relay_server.py pc_update.py pc/* "$(REL)/PC/"
	cp README.md "$(REL)/README.txt"
	cp LICENSE "$(REL)/LICENSE.txt"
	cd release && zip -qrX ShareBridge-$(VERSION).zip ShareBridge-$(VERSION)
	mkdir -p release/src/ShareBridge-$(VERSION)-source
	cp -r source tests pc Makefile README.md LICENSE .gitignore relay_server.py pc_update.py release/src/ShareBridge-$(VERSION)-source/
	rm -rf release/src/ShareBridge-$(VERSION)-source/tests/__pycache__
	cd release/src && zip -qrX ../ShareBridge-$(VERSION)-source.zip ShareBridge-$(VERSION)-source
	rm -rf release/src

clean:
	rm -rf build release *.nro
.PHONY: all switch2 both test release clean
