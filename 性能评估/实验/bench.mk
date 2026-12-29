# 从示例的“源码”目录执行 make -f Makefile -f /path/to/bench.mk bench
bench_make := $(lastword $(MAKEFILE_LIST))
bench_src := $(dir $(bench_make))bench.c $(filter-out app/main.c,$(SOURCES))

.PHONY: bench
bench: build/api-bench
build/api-bench: $(bench_src) $(HEADERS) $(V)/.ready Makefile $(bench_make)
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -fno-strict-aliasing -Wall -Wextra $(bench_src) $(LDFLAGS) $(LDLIBS) -o $@

# 只统计套接字传输量，不参与时延测量。
bench: build/socket-count
build/socket-count: $(dir $(bench_make))sockets.c $(SOURCES) $(HEADERS) $(V)/.ready Makefile $(bench_make)
	$(CC) $(CPPFLAGS) -I. $(CFLAGS) -std=c11 -fno-strict-aliasing -Wall -Wextra $< $(filter-out app/main.c,$(SOURCES)) $(LDFLAGS) $(LDLIBS) -o $@
