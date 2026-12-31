package entropy

import (
"bytes"
"testing"
)

func TestEntropyThresholds(t *testing.T) {
analyzer := New(7.2, t.TempDir())

low, err := analyzer.AnalyzePayload("10.100.0.10", bytes.Repeat([]byte("A"), 64))
if err != nil {
t.Fatalf("AnalyzePayload low: %v", err)
}
if low.Exfiltration || low.ActionTaken != "ALLOWED_NORMAL_TRAFFIC" {
t.Fatalf("unexpected low-entropy result: %+v", low)
}

highInput := make([]byte, 256)
for i := range highInput {
highInput[i] = byte(i)
}
high, err := analyzer.AnalyzePayload("198.51.100.45", highInput)
if err != nil {
t.Fatalf("AnalyzePayload high: %v", err)
}
if !high.Exfiltration || high.ActionTaken != "QUARANTINED_HIGH_ENTROPY_EXFILTRATION" {
t.Fatalf("unexpected high-entropy result: %+v", high)
}
}