# Build the execwit BPF object. Needs clang and the libbpf headers
# (Debian/Ubuntu: apt install clang libbpf-dev). Loading needs no libbpf.
CLANG ?= clang
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)
BPF_CFLAGS ?= -O2 -g -target bpf -Wall -I/usr/include/$(MULTIARCH) $(EXTRA_CFLAGS)

all: execwit.bpf.o

execwit.bpf.o: execwit.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f execwit.bpf.o

.PHONY: all clean
