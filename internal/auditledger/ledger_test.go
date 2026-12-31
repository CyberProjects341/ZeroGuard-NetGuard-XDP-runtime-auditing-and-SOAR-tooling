package auditledger

import (
"encoding/json"
"os"
"path/filepath"
"testing"
)

func TestLedgerChainAndPersistence(t *testing.T) {
dir := t.TempDir()
ledger := New(dir)

if _, err := ledger.RecordEvent("UNAUTHORIZED_SYSCALL_BLOCKED", "eBPF LSM", "Blocked setns"); err != nil {
t.Fatalf("RecordEvent 1: %v", err)
}
if _, err := ledger.RecordEvent("XDP_PACKET_QUARANTINE", "XDP Filter", "Dropped IP"); err != nil {
t.Fatalf("RecordEvent 2: %v", err)
}
if !ledger.VerifyChain() {
t.Fatal("expected valid hash chain")
}

raw, err := os.ReadFile(filepath.Join(dir, "ledger", "immutable_audit_chain.json"))
if err != nil {
t.Fatalf("ReadFile: %v", err)
}
var disk []AuditBlock
if err := json.Unmarshal(raw, &disk); err != nil {
t.Fatalf("Unmarshal: %v", err)
}
if len(disk) != 3 {
t.Fatalf("expected 3 blocks on disk, got %d", len(disk))
}

ledger.Chain[1].PayloadDesc = "tampered"
if ledger.VerifyChain() {
t.Fatal("expected tamper to invalidate chain")
}
}