# 在非系统路径安装 OpenSSL 3 时设置 OPENSSL_ROOT_DIR。
OPENSSL_ROOT_DIR ?= $(firstword $(wildcard /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3))
V = build/vendor
S = $(V)/libsodium-stable/src/libsodium
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -Iinclude -Isrc/internal -I$(S)/include -I$(V)/oqs/include -I$(V)/liboqs/src/common/pqclean_shims
CFLAGS ?= -O2
ifneq ($(strip $(OPENSSL_ROOT_DIR)),)
CPPFLAGS += -I"$(OPENSSL_ROOT_DIR)/include"
LDFLAGS += -L"$(OPENSSL_ROOT_DIR)/lib"
endif
LDLIBS = $(V)/libmlkem.a $(V)/oqs/lib/liboqs.a $(S)/.libs/libsodium.a -lcrypto -lm -pthread
SOURCES = app/main.c src/provision.c src/ctap.c src/pake/tempo.c src/webauthn.c $(wildcard src/vendor/tempo/*.c)
HEADERS = $(wildcard include/*.h src/internal/*.h src/vendor/tempo/*.h app/*.h)
APP = build/fido-demo

.PHONY: all test deps clean
all: $(APP)
deps: $(V)/.ready
$(V)/.ready: src/vendor/build.sh src/vendor/SHA256SUMS $(wildcard src/vendor/*.tar.gz)
	sh src/vendor/build.sh
$(APP): $(SOURCES) $(HEADERS) $(V)/.ready Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -fno-strict-aliasing -Wall -Wextra $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@
test: $(APP)
	sh examples/relogin.sh $(APP)
clean:
	rm -f $(APP)
