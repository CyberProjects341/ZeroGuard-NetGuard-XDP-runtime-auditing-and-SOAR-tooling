package auditledger

import (
"crypto/sha256"
"encoding/hex"
"encoding/json"
"fmt"
"os"
"path/filepath"
"time"
)

type AuditBlock struct {
Index        int    `json:"index"`
Timestamp    string `json:"timestamp"`
EventType    string `json:"event_type"`
Subsystem    string `json:"subsystem"`
PayloadDesc  string `json:"payload_desc"`
PreviousHash string `json:"previous_hash"`
Hash         string `json:"hash"`
}

type ImmutableAuditLedger struct {
Chain   []AuditBlock
BaseDir string
}

func CalculateHash(b AuditBlock) string {
record := fmt.Sprintf("%d%s%s%s%s%s", b.Index, b.Timestamp, b.EventType, b.Subsystem, b.PayloadDesc, b.PreviousHash)
sum := sha256.Sum256([]byte(record))
return hex.EncodeToString(sum[:])
}

func New(baseDir string) *ImmutableAuditLedger {
if baseDir == "" {
baseDir = "."
}
genesis := AuditBlock{
Index:        0,
Timestamp:    time.Now().UTC().Format(time.RFC3339),
EventType:    "GENESIS_BLOCK",
Subsystem:    "Audit Ledger",
PayloadDesc:  "ZeroGuard Secure Cryptographic Audit Ledger Initialized.",
PreviousHash: "0000000000000000000000000000000000000000000000000000000000000000",
}
genesis.Hash = CalculateHash(genesis)
return &ImmutableAuditLedger{
Chain:   []AuditBlock{genesis},
BaseDir: baseDir,
}
}

func (l *ImmutableAuditLedger) RecordEvent(eventType, subsystem, desc string) (AuditBlock, error) {
prev := l.Chain[len(l.Chain)-1]
block := AuditBlock{
Index:        prev.Index + 1,
Timestamp:    time.Now().UTC().Format(time.RFC3339),
EventType:    eventType,
Subsystem:    subsystem,
PayloadDesc:  desc,
PreviousHash: prev.Hash,
}
block.Hash = CalculateHash(block)
l.Chain = append(l.Chain, block)

ledgerDir := filepath.Join(l.BaseDir, "ledger")
if err := os.MkdirAll(ledgerDir, 0o755); err != nil {
return AuditBlock{}, err
}
data, err := json.MarshalIndent(l.Chain, "", "  ")
if err != nil {
return AuditBlock{}, err
}
if err := os.WriteFile(filepath.Join(ledgerDir, "immutable_audit_chain.json"), data, 0o644); err != nil {
return AuditBlock{}, err
}
return block, nil
}

func (l *ImmutableAuditLedger) VerifyChain() bool {
if len(l.Chain) == 0 {
return false
}
if l.Chain[0].Hash != CalculateHash(l.Chain[0]) {
return false
}
for i := 1; i < len(l.Chain); i++ {
prev := l.Chain[i-1]
curr := l.Chain[i]
if curr.PreviousHash != prev.Hash || curr.Hash != CalculateHash(curr) {
return false
}
}
return true
}