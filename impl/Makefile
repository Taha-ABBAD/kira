# KIRA reference implementation (host build). See ../README.md.
CC      ?= cc
OPENSSL ?= $(shell brew --prefix openssl@3 2>/dev/null || echo /usr)
MLK     := third_party/mlkem-native/mlkem
ASCON   := third_party/ascon-c/ref
WARN    := -Wall -Wextra -Wshadow -Wpointer-arith -Wmissing-prototypes -Werror
CFLAGS  ?= -O2
override CFLAGS += -std=c11 $(WARN) -Isrc -I$(MLK) -I$(ASCON) -I$(OPENSSL)/include $(EXTRA_CFLAGS)
LDLIBS  += -L$(OPENSSL)/lib -lcrypto

BUILD   := build
CORE    := src/kira_util.c src/kira_keccak.c src/kira_cbor.c src/kira_prims.c src/kira_proto.c
OBJS    := $(CORE:src/%.c=$(BUILD)/%.o) $(BUILD)/mlkem_native_all.o $(BUILD)/ascon_aead.o $(BUILD)/ascon_printstate.o

.PHONY: all test kat clean
all: $(BUILD)/test_prims $(BUILD)/test_proto $(BUILD)/kira_tvgen

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c src/*.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

# third-party code: upstream warnings are not ours to fix
$(BUILD)/mlkem_native_all.o: src/mlkem_native_all.c src/kira_mlkem_config.h | $(BUILD)
	$(CC) $(filter-out -Werror -Wmissing-prototypes,$(CFLAGS)) -c $< -o $@
$(BUILD)/ascon_aead.o: $(ASCON)/aead.c | $(BUILD)
	$(CC) $(filter-out -Werror -Wmissing-prototypes,$(CFLAGS)) -Isrc/ascon_glue -c $< -o $@
$(BUILD)/ascon_printstate.o: $(ASCON)/printstate.c | $(BUILD)
	$(CC) $(filter-out -Werror -Wmissing-prototypes,$(CFLAGS)) -c $< -o $@

$(BUILD)/test_prims: tests/test_prims.c $(OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)
$(BUILD)/test_proto: tests/test_proto.c tests/kira_testlib.c $(OBJS)
	$(CC) $(CFLAGS) -Itests $^ -o $@ $(LDLIBS)
$(BUILD)/kira_tvgen: tools/kira_tvgen.c tests/kira_testlib.c $(OBJS)
	$(CC) $(CFLAGS) -Itests $^ -o $@ $(LDLIBS)

$(BUILD)/ct_check: ct/ct_check.c tests/kira_testlib.c $(OBJS)
	$(CC) $(CFLAGS) -Itests $^ -o $@ $(LDLIBS)

# Host benchmarks: build with `make bench` (separate -O3 build dir)
$(BUILD)/bench_main: bench/bench_main.c bench/bench_common.c tests/kira_testlib.c $(OBJS)
	$(CC) $(CFLAGS) -Itests -Ibench $^ -o $@ $(LDLIBS)
$(BUILD)/bench_tls: bench/bench_tls.c bench/bench_common.c
	$(CC) $(CFLAGS) -Ibench $^ -o $@ $(LDLIBS) -lssl
.PHONY: bench
bench:
	$(MAKE) BUILD=build-bench CFLAGS=-O3 build-bench/bench_main build-bench/bench_tls
test: all
	$(BUILD)/test_prims third_party/ascon-c/LWC_AEAD_KAT_128_128.txt
	$(BUILD)/test_proto

kat: $(BUILD)/kira_tvgen
	$(BUILD)/kira_tvgen kat

clean:
	rm -rf $(BUILD) build-bench
