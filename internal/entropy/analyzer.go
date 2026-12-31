package entropy

import (
"encoding/json"
"math"
"os"
"path/filepath"
"time"
)

type EntropyAuditRecord struct {
Timestamp      string  `json:"timestamp"`
SourcePeer     string  `json:"source_peer"`
PayloadSize    int     `json:"payload_size"`
ShannonEntropy float64 `json:"shannon_entropy"`
Exfiltration   bool    `json:"exfiltration_detected"`
ActionTaken    string  `json:"action_taken"`
}

type Analyzer struct {
EntropyThreshold float64
BaseDir          string
}

func New(threshold float64, baseDir string) *Analyzer {
if baseDir == "" {
baseDir = "."
}
return &Analyzer{
EntropyThreshold: threshold,
BaseDir:          baseDir,
}
}

func CalculateShannonEntropy(data []byte) float64 {
if len(data) == 0 {
return 0.0
}
var freq [256]float64
for _, b := range data {
freq[b]++
}
entropy := 0.0
length := float64(len(data))
for _, count := range freq {
if count == 0 {
continue
}
p := count / length
entropy -= p * math.Log2(p)
}
return entropy
}

func (a *Analyzer) AnalyzePayload(sourcePeer string, payload []byte) (EntropyAuditRecord, error) {
score := CalculateShannonEntropy(payload)
exfiltration := score >= a.EntropyThreshold && len(payload) > 32
action := "ALLOWED_NORMAL_TRAFFIC"
if exfiltration {
action = "QUARANTINED_HIGH_ENTROPY_EXFILTRATION"
}

record := EntropyAuditRecord{
Timestamp:      time.Now().UTC().Format(time.RFC3339),
SourcePeer:     sourcePeer,
PayloadSize:    len(payload),
ShannonEntropy: score,
Exfiltration:   exfiltration,
ActionTaken:    action,
}

logDir := filepath.Join(a.BaseDir, "logs")
if err := os.MkdirAll(logDir, 0o755); err != nil {
return EntropyAuditRecord{}, err
}
data, err := json.MarshalIndent(record, "", "  ")
if err != nil {
return EntropyAuditRecord{}, err
}
if err := os.WriteFile(filepath.Join(logDir, "entropy_audit.json"), data, 0o644); err != nil {
return EntropyAuditRecord{}, err
}
return record, nil
}