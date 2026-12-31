#include <linux/bpf.h>

int netguard_xdp_stub(void *ctx) {
    return XDP_PASS;
}