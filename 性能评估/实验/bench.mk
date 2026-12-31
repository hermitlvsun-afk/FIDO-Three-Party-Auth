# 从源码目录执行 make -f Makefile -f ../性能评估/实验/bench.mk bench
bench_make := $(lastword $(MAKEFILE_LIST))
exp := $(dir $(bench_make))
lib := build/bench-oqs/lib/liboqs.a
files := $(exp)bench.c $(exp)signature.c $(filter-out app/main.c,$(SOURCES))
libs := $(subst $(V)/oqs/lib/liboqs.a,$(lib),$(LDLIBS))

.PHONY: bench
bench: build/api-bench

$(lib): $(V)/.ready $(exp)signatures.sh
	sh $(exp)signatures.sh

build/api-bench: $(lib) $(files) $(HEADERS) $(exp)measure.h Makefile $(bench_make)
	$(CC) -Ibuild/bench-oqs/include $(CPPFLAGS) $(CFLAGS) -std=c11 -fno-strict-aliasing -Wall -Wextra $(files) $(LDFLAGS) $(libs) -o $@
