package ebpfmeter

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -strip llvm-strip -target bpfel -type flow_key -type flow_val meter ./bpf/meter.c -- -O2 -g -Wall -Werror -D__TARGET_ARCH_x86
