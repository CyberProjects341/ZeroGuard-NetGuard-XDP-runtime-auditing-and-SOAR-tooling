CC ?= clang
CFLAGS ?= -O2 -g -target bpf

GO_CMD_DIRS := $(wildcard cmd/*)
GO_BINS := $(patsubst cmd/%,bin/%,$(GO_CMD_DIRS))

.PHONY: all directories bpf go test clean

all: directories bpf go test

directories:
mkdir -p bin bpf logs reports

bpf:
$(CC) $(CFLAGS) -c bpf/netguard_xdp.c -o bpf/netguard_xdp.o
$(CC) $(CFLAGS) -c bpf/syscall_shield.lsm.c -o bpf/syscall_shield.lsm.o

bin/%: cmd/%
@mkdir -p bin
go build -o $@ ./$<

go: $(GO_BINS)

test:
go test -v ./...

clean:
rm -rf bin/ bpf/*.o logs/ reports/ backups/ forensics/ ledger/ deploy/