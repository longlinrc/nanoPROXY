PS5_HOST ?= ps5
PS5_PORT ?= 9021
PS5_PAYLOAD_SDK ?= /Users/charlesren/.gemini/antigravity/scratch/ps5-payload-sdk

VERSION ?= 2.1.0
GIT_REV := $(shell git rev-parse --short HEAD 2>/dev/null || echo nogit)
BUILD_DATE := $(shell date +%Y%m%d_%H%M%S)
BUILD_ID := $(GIT_REV)-$(BUILD_DATE)

VERSION_FLAGS := -DNANOPROXY_VERSION=\"$(VERSION)\" -DNANOPROXY_BUILD_ID=\"$(BUILD_ID)\"

ELF := nanoproxy.elf
HOST_BIN := nanoproxy-host

CC := clang
LD := $(firstword $(wildcard /opt/homebrew/bin/x86_64-elf-ld /usr/local/bin/x86_64-elf-ld) ld.lld)
STRIP := $(firstword $(wildcard /opt/homebrew/bin/x86_64-elf-strip /usr/local/bin/x86_64-elf-strip) llvm-strip)

CFLAGS := -Wall -Wextra -Werror -O2 -std=c11 -DPLATFORM_PS5=1 $(VERSION_FLAGS)
LDLIBS := -lc -lpthread -lkernel -lSceLibcInternal -lSceNet

HOST_CC ?= cc
HOST_CFLAGS := -Wall -Wextra -Werror -O2 -std=c11 -DPLATFORM_HOST=1 $(VERSION_FLAGS)
HOST_LDLIBS := -lpthread

.PHONY: all host clean test

all: $(ELF)

$(ELF): main.c
	$(CC) -target x86_64-sie-ps5 \
		-isysroot $(PS5_PAYLOAD_SDK) \
		-isystem $(PS5_PAYLOAD_SDK)/target/include \
		-fno-stack-protector -fno-plt -femulated-tls \
		$(CFLAGS) -c main.c -o main.o
	$(LD) -m elf_x86_64 -pie \
		-T$(PS5_PAYLOAD_SDK)/ldscripts/elf_x86_64.x \
		--eh-frame-hdr -z max-page-size=0x4000 --hash-style=gnu \
		-L$(PS5_PAYLOAD_SDK)/target/lib \
		$(PS5_PAYLOAD_SDK)/target/lib/crt1.o main.o \
		$(LDLIBS) -o $@
	$(STRIP) --strip-all $@
	rm -f main.o

host: $(HOST_BIN)

$(HOST_BIN): main.c
	$(HOST_CC) $(HOST_CFLAGS) -o $@ $^ $(HOST_LDLIBS)

clean:
	rm -f $(ELF) $(HOST_BIN) main.o

test: $(ELF)
	$(PS5_PAYLOAD_SDK)/bin/prospero-deploy -h $(PS5_HOST) -p $(PS5_PORT) $^
