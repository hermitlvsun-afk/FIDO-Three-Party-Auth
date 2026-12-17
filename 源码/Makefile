VENDOR := ../third_party
READY := $(VENDOR)/build/.ready
SODIUM := $(VENDOR)/build/libsodium-stable/src/libsodium
OQS := $(VENDOR)/build/oqs
CRYPTO := $(VENDOR)/build/openssl-3.0.18
DATA_DIR ?= $(if $(DEPS),$(DEPS)/liboqs/my_code_for_2faake,build/data)
CC = clang
CPPFLAGS += -Iinclude -I"$(SODIUM)/include" -I"$(OQS)/include" -I"$(CRYPTO)/include"
CFLAGS ?= -O2
FLAGS = $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG
LDLIBS = "$(OQS)/lib/liboqs.a" "$(SODIUM)/.libs/libsodium.a" "$(CRYPTO)/libcrypto.a" -framework CoreFoundation
LIB = build/libfido.a
OBJ = build/ctap.o build/webauthn.o build/fido.o
HEADERS = $(wildcard include/*.h)
.PHONY: all test benchmark clean
all: $(LIB)
build:
	mkdir -p build
build/%.o: src/%.c $(HEADERS) $(READY) | build
	$(CC) $(FLAGS) -c $< -o $@
$(LIB): $(OBJ)
	ar rcs $@ $^
build/test_cpace: tests/test_cpace.c tests/vectors/cpace_draft21.h src/ctap.c $(HEADERS) $(READY) | build
	$(CC) $(FLAGS) $< $(LDLIBS) -o $@
build/test_%: tests/test_%.c $(LIB)
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
build/benchmark: tests/benchmark/benchmark_fido.c $(LIB)
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
test: prepare-data build/test_cpace build/test_ctap build/test_webauthn
	./build/test_cpace
	@echo "CPace draft-21 B.3 IR vector passed"
	./build/test_ctap
	DATA_DIR="$(DATA_DIR)" ./build/test_webauthn
benchmark: build/benchmark
	./build/benchmark > build/repeat.csv
	test "$$(wc -l < build/repeat.csv)" -eq 2001
clean:
	rm -rf build

.PHONY: timing bio report archive reproduce
build/bench-%: tests/benchmark/benchmark_fido.c src/ctap.c src/webauthn.c src/fido.c $(HEADERS) $(READY) | build
	$(CC) $(FLAGS) -DFIDO_KYBER=$* $(filter %.c,$^) $(LDLIBS) -o $@
timing: build/bench-512 build/bench-768 build/bench-1024
	@set -e; for k in 512 768 1024; do \
	  ./build/bench-$$k > build/kyber$$k.tmp; \
	  test "$$(wc -l < build/kyber$$k.tmp)" -eq 2001; \
	  mv build/kyber$$k.tmp build/kyber$$k.csv; done
build/bio: tests/benchmark/bio.c | build
	$(CC) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG $< -o $@
bio: prepare-data build/bio
	@test -n "$(DATA_DIR)" || { echo "make bio requires DATA_DIR"; exit 1; }
	./build/bio "$(DATA_DIR)" > build/distances.tmp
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

.PHONY: deps distclean
deps: $(READY)
$(READY): $(VENDOR)/build.sh $(VENDOR)/SHA256SUMS $(wildcard $(VENDOR)/*.tar.gz)
	sh $(VENDOR)/build.sh
distclean: clean
	rm -rf ../third_party/build

.PHONY: prepare-data verify-bio
prepare-data: | build
ifeq ($(DATA_DIR),build/data)
	cd data && LC_ALL=C shasum -a 256 -c SHA256SUMS
	mkdir -p build/data/datasets_npy
	cp data/expect_all_CASIA.txt build/data/
	@set -e; for name in lfw cfp cmupie colorferetfafb facescrub; do \
	  gzip -dc "data/$$name"_features.txt.gz > "build/data/datasets_npy/$$name"_features.txt; done
endif
verify-bio: bio
	cmp results/distances.csv build/distances.csv
	@echo "All five distance histograms match."
