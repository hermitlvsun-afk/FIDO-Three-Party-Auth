VENDOR := src/vendor
READY := build/vendor/.ready
SODIUM := build/vendor/libsodium-stable/src/libsodium
OQS := build/vendor/oqs
DATA_DIR ?= build/data
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -Iinclude -Isrc/internal -I"$(SODIUM)/include" -I"$(OQS)/include"
CFLAGS ?= -O2
FLAGS = $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG
LDLIBS = build/vendor/libmlkem.a "$(OQS)/lib/liboqs.a" "$(SODIUM)/.libs/libsodium.a" -lm -pthread
# Keep each compiler/flags combination independent, even on a one-second
# filesystem clock. Vendor archives and raw measurements stay in build/.
quote = '$(subst ','"'"',$(1))'
CONFIG := $(shell printf '%s\n' $(call quote,$(CC)) $(call quote,$(FLAGS)) $(call quote,$(LDLIBS)) | LC_ALL=C shasum -a 256 | awk '{print $$1}')
ifeq ($(CONFIG),)
$(error Cannot identify the build configuration)
endif
OUT := build/config/$(CONFIG)
LIB := $(OUT)/libfido.a
SOURCES = src/roles.c src/provision.c src/wire.c src/state.c src/pake/tempo.c src/ctap.c src/webauthn.c src/fido.c
OBJ = $(addprefix $(OUT)/,$(notdir $(SOURCES:.c=.o)))
RAW = -D_DARWIN_C_SOURCE -DFIDO_BENCH_RAW
BENCH_FLAGS = $(filter-out -DFIDO_MLKEM=%,$(FLAGS)) $(RAW)
export PYTHONDONTWRITEBYTECODE = 1
HEADERS = $(wildcard include/*.h src/internal/*.h)
.PHONY: all test benchmark clean
all: build/libfido.a
build $(OUT):
	mkdir -p $@

# Refresh public paths on every request, including a switch back to a
# previously built profile. Internal links always use the selected library.
PROGRAMS := libfido.a $(notdir $(OBJ)) benchmark signatures ipc-1024 bio report \
    $(addprefix demo-,single dual restore recover roles_ipc roles_app) \
    $(addprefix test_,provision tempo flow kem ctap webauthn records features) \
    $(foreach family,bench single dual roles,$(addprefix $(family)-,512 768 1024))
PUBLIC := $(addprefix build/,$(PROGRAMS))
.PHONY: $(PUBLIC) demo restore dual matrix recover test-ipc test-restart signatures test-build
$(PUBLIC): build/%: $(OUT)/%
	@ln -sf "config/$(CONFIG)/$*" "$@"

$(OUT)/demo-%: examples/%.c $(LIB) | build/libfido.a
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
demo: build/demo-single
	./build/demo-single
dual: build/demo-dual
	./build/demo-dual
restore: build/demo-restore
	./build/demo-restore
recover: build/demo-recover
	./build/demo-recover
$(OUT)/demo-roles_app: examples/roles_store.h
test-restart: build/demo-roles_app
	sh examples/run_roles_app.sh ./build/demo-roles_app
test-ipc: build/demo-roles_ipc
	sh tests/test_ipc.sh ./build/demo-roles_ipc
$(OUT)/tempo.o: src/pake/tempo.c $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(FLAGS) -c $< -o $@
$(OUT)/%.o: src/%.c $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(FLAGS) -c $< -o $@
$(LIB): $(OBJ)
	ar rcs $@ $^
$(OUT)/test_%: tests/test_%.c $(LIB) | build/libfido.a
	$(CC) $(FLAGS) $< $(LIB) $(LDLIBS) -o $@
$(OUT)/benchmark: tests/benchmark/benchmark_fido.c $(SOURCES) $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(FLAGS) $(RAW) $(filter %.c,$^) $(LDLIBS) -o $@
$(OUT)/signatures: tests/benchmark/signatures.c $(SOURCES) $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=1024 $(filter %.c,$^) $(LDLIBS) -o $@
signatures: build/signatures
	CC="$(CC)" sh tools/measure.sh build/signatures build/signatures "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS))" --signatures
$(OUT)/ipc-1024: examples/roles_ipc.c $(SOURCES) $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=1024 $(filter %.c,$^) $(LDLIBS) -o $@
ROLE_BINS = build/roles-512 build/roles-768 build/roles-1024
$(OUT)/roles-%: examples/roles_ipc.c $(SOURCES) $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=$* -DFIDO_BENCH_REGISTER $(filter %.c,$^) $(LDLIBS) -o $@
.PHONY: roles-timing
roles-timing: $(ROLE_BINS)
	CC="$(CC)" $(PYTHON) tools/roles.py measure "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS))"
test: build/test_provision build/test_tempo build/test_flow build/test_kem build/test_ctap build/test_webauthn build/test_records
	./build/test_provision
	./build/test_tempo
	./build/test_kem
	./build/test_flow
	./build/test_ctap
	./build/test_webauthn
	./build/test_records
.PHONY: test-data
$(OUT)/test_features $(OUT)/bio: tests/feature_data.h
test-data: prepare-data build/test_webauthn build/test_features
	./build/test_webauthn
	./build/test_features "$(DATA_DIR)" > build/features.tmp
	mv build/features.tmp build/features.csv
	cat build/features.csv
	cmp results/features.csv build/features.csv
benchmark: build/benchmark
	CC="$(CC)" sh tools/measure.sh build/benchmark build/repeat "$(CFLAGS)"
clean:
	rm -rf build

.PHONY: timing bio report archive reproduce
$(OUT)/bench-%: tests/benchmark/benchmark_fido.c $(SOURCES) $(HEADERS) $(READY) Makefile | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=$* $(filter %.c,$^) $(LDLIBS) -o $@
DUAL_BINS = build/dual-512 build/dual-768 build/dual-1024
BENCHES = build/bench-512 build/bench-768 build/bench-1024
.PHONY: webauthn
timing: $(BENCHES) webauthn
	@set -e; for k in 512 768 1024; do \
	  CC="$(CC)" sh tools/measure.sh build/bench-$$k build/mlkem$$k "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS)) -DFIDO_MLKEM=$$k"; \
	done
webauthn: $(BENCHES)
	@set -e; for k in 512 768 1024; do \
	  CC="$(CC)" sh tools/measure.sh build/bench-$$k build/web$$k "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS)) -DFIDO_MLKEM=$$k" --web; \
	done
$(OUT)/bio: tests/benchmark/bio.c include/biometric.h Makefile | $(OUT)
	$(CC) -Iinclude $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG $< -o $@
bio: prepare-data build/bio
	@test -n "$(DATA_DIR)" || { echo "make bio requires DATA_DIR"; exit 1; }
	./build/bio "$(DATA_DIR)" > build/distances.tmp
	mv build/distances.tmp build/distances.csv
$(OUT)/report: tools/report.c Makefile | $(OUT)
	$(CC) -Iinclude $(CFLAGS) -std=c11 -Wall -Wextra -Werror -UNDEBUG $< -lm -o $@
report: single-report dual-report
archive: single-archive dual-archive
.PHONY: dual-report dual-archive dual-timing dual-pdf dual-reproduce
dual-report: build/report
	sh tools/check-meta.sh build repeat
	./build/report build repeat.csv
	$(PYTHON) tools/single.py build --dual
dual-archive: build/report
	sh tools/check-meta.sh results raw
	./build/report results raw.csv
	$(PYTHON) tools/single.py results --dual
dual-timing: $(DUAL_BINS) build/ipc-1024
	CC="$(CC)" $(PYTHON) tools/single.py measure "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS))" --dual
dual-pdf:
	@set -e; for n in 1 2; do xelatex -halt-on-error -interaction=batchmode -output-directory=build build/dual-performance.tex; done
dual-reproduce:
	$(MAKE) test
	$(MAKE) roles-timing
	$(MAKE) dual-timing
	$(MAKE) benchmark
	$(MAKE) timing
	$(MAKE) signatures
	$(MAKE) test-data verify-bio
	$(MAKE) dual-report
	$(MAKE) dual-pdf
reproduce:
	$(MAKE) test
	$(MAKE) roles-timing
	$(MAKE) dual-timing
	$(MAKE) benchmark
	$(MAKE) timing
	$(MAKE) single-timing
	$(MAKE) signatures
	$(MAKE) test-data verify-bio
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
	@echo "Build directory removed."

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

test-build: deps
	+sh tests/test_build.sh "$(MAKE)"

matrix:
	@set -e; for k in 512 768 1024; do \
	  echo "Testing ML-KEM-$$k"; \
	  $(MAKE) CFLAGS="$(filter-out -DFIDO_MLKEM=%,$(CFLAGS)) -DFIDO_MLKEM=$$k" test demo dual restore recover; \
	done
	$(MAKE) test demo dual restore recover

# Single-factor measurements do not require biometric inputs.
PYTHON ?= python3
SINGLE_BINS = build/single-512 build/single-768 build/single-1024
BENCH_INPUTS = Makefile tests/benchmark/single.c $(SOURCES) $(HEADERS) $(READY)
$(OUT)/single-%: $(BENCH_INPUTS) | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=$* $(filter %.c,$^) $(LDLIBS) -o $@
$(OUT)/dual-%: $(BENCH_INPUTS) | $(OUT)
	$(CC) $(BENCH_FLAGS) -DFIDO_MLKEM=$* -DFIDO_BENCH_DUAL $(filter %.c,$^) $(LDLIBS) -o $@
.PHONY: single-timing single-report single-archive single-pdf single-reproduce
single-timing: $(SINGLE_BINS) build/ipc-1024
	CC="$(CC)" $(PYTHON) tools/single.py measure "$(filter-out -DFIDO_MLKEM=%,$(CFLAGS))"
single-report: | build
	sh tools/check-meta.sh build --web
	$(PYTHON) tools/single.py build
single-archive: | build
	sh tools/check-meta.sh results --web
	$(PYTHON) tools/single.py results
single-pdf:
	@set -e; for n in 1 2; do xelatex -halt-on-error -interaction=batchmode -output-directory=build build/single-performance.tex; done
single-reproduce:
	$(MAKE) test
	$(MAKE) roles-timing
	$(MAKE) single-timing
	$(MAKE) webauthn
	$(MAKE) signatures
	$(MAKE) single-report
	$(MAKE) single-pdf
