CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Wall -Wextra

SRC_BPF := src/bpf/sentinel.bpf.c
BUILD_DIR := build
OBJ_BPF := $(BUILD_DIR)/sentinel.bpf.o

.PHONY: all clean run index

all: $(OBJ_BPF)

$(OBJ_BPF): $(SRC_BPF)
    @mkdir -p $(BUILD_DIR)
    $(CLANG) $(BPF_CFLAGS) -c $< -o $@
    @echo "[OK] Compiled eBPF RingBuf probe: $@"

run: all
    sudo python3 src/agent/sentinel_loader.py

index:
    python3 scripts/build_index.py

clean:
    rm -rf $(BUILD_DIR)
