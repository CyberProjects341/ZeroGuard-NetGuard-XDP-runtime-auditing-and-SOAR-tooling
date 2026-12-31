package compliance

import "testing"

func TestGenerateReport(t *testing.T) {
auditor := New("NIST SP 800-53 Rev. 5 & SOC 2 Type II", t.TempDir())
mappings, err := auditor.GenerateReport()
if err != nil {
t.Fatalf("GenerateReport: %v", err)
}
if len(mappings) != 4 {
t.Fatalf("expected 4 control mappings, got %d", len(mappings))
}
for _, m := range mappings {
if m.ComplianceStatus != "SATISFIED_FULLY" {
t.Fatalf("control %s not satisfied: %s", m.ControlID, m.ComplianceStatus)
}
}
}