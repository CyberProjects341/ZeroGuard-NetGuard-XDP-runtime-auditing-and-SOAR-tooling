package main

import (
"fmt"
"log"

"github.com/CyberProjects341/zeroguard-mesh-security/internal/auditledger"
)

func main() {
ledger := auditledger.New(".")
b1, err := ledger.RecordEvent("UNAUTHORIZED_SYSCALL_BLOCKED", "eBPF LSM", "Intercepted illegal setns namespace pivot from PID 4122.")
if err != nil {
log.Fatal(err)
}
b2, err := ledger.RecordEvent("XDP_PACKET_QUARANTINE", "XDP Filter", "Dropped SYN-flood packet stream from 198.51.100.45.")
if err != nil {
log.Fatal(err)
}
fmt.Printf("[+] Recorded blocks #%d and #%d (valid=%v)\n", b1.Index, b2.Index, ledger.VerifyChain())
}