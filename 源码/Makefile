DEPS ?= $(abspath ../../realization_2famcms)
CRYPTO_DIR ?= $(dir $(firstword $(wildcard /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib /usr/local/opt/openssl@3/lib/libcrypto.3.dylib /Library/Frameworks/*.framework/Versions/*/lib/libcrypto.3.dylib)))
SODIUM := $(DEPS)/libsodium-stable/src/libsodium
OQS := $(DEPS)/liboqs/build
CC = clang
CPPFLAGS += -Iinclude -I"$(SODIUM)/include" -I"$(OQS)/include"
CFLAGS ?= -O2
FLAGS = $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG
LDLIBS = "$(OQS)/lib/liboqs.a" "$(SODIUM)/.libs/libsodium.a" "$(CRYPTO_DIR)/libcrypto.3.dylib" -Wl,-rpath,"$(CRYPTO_DIR)" -framework CoreFoundation
LIB = build/libfido.a
OBJ = build/ctap.o build/webauthn.o build/fido.o
HEADERS = $(wildcard include/*.h)
.PHONY: all test benchmark clean
all: $(LIB)
build:
	mkdir -p build
build/%.o: src/%.c $(HEADERS) | build
	$(CC) $(FLAGS) -c $< -o $@
$(LIB): $(OBJ)
	ar rcs $@ $^
build/test_cpace: tests/test_cpace.c tests/vectors/cpace_draft21.h src/ctap.c $(HEADERS) | build
	$(CC) $(FLAGS) $< $(LDLIBS) -o $@
build/test_%: tests/test_%.c $(LIB)
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
build/benchmark: tests/benchmark/benchmark_fido.c $(LIB)
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
test: build/test_cpace build/test_ctap build/test_webauthn
	./build/test_cpace
	@echo "CPace draft-21 B.3 IR vector passed"
	./build/test_ctap
	DEPS="$(DEPS)" ./build/test_webauthn
benchmark: build/benchmark
	./build/benchmark > build/repeat.csv
	test "$$(wc -l < build/repeat.csv)" -eq 2001
clean:
	rm -rf build

.PHONY: timing bio report archive reproduce
build/bench-%: tests/benchmark/benchmark_fido.c src/ctap.c src/webauthn.c src/fido.c $(HEADERS) | build
	$(CC) $(FLAGS) -DFIDO_KYBER=$* $(filter %.c,$^) $(LDLIBS) -o $@
timing: build/bench-512 build/bench-768 build/bench-1024
	@set -e; for k in 512 768 1024; do \
	  ./build/bench-$$k > build/kyber$$k.tmp; \
	  test "$$(wc -l < build/kyber$$k.tmp)" -eq 2001; \
	  mv build/kyber$$k.tmp build/kyber$$k.csv; done
build/bio: tests/benchmark/bio.c | build
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG $< -o $@
bio: build/bio
	./build/bio "$(DEPS)/liboqs/my_code_for_2faake" > build/distances.tmp
	mv build/distances.tmp build/distances.csv
build/report: tools/report.c | build
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG $< -lm -o $@
report: build/report
	./build/report build repeat.csv
archive: build/report
	./build/report results raw.csv
reproduce:
	$(MAKE) test
	$(MAKE) benchmark
	$(MAKE) timing
	$(MAKE) bio
	$(MAKE) report

.PHONY: pdf
pdf:
	@set -e; for mode in single dual; do \
	  for pass in 1 2; do \
	    xelatex -halt-on-error -interaction=batchmode -output-directory=build build/$$mode-performance.tex; \
	  done; done
