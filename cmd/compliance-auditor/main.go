package main

import (
"fmt"
"log"

"github.com/CyberProjects341/zeroguard-mesh-security/internal/compliance"
)

func main() {
auditor := compliance.New("NIST SP 800-53 Rev. 5 & SOC 2 Type II", ".")
mappings, err := auditor.GenerateReport()
if err != nil {
log.Fatal(err)
}
fmt.Printf("[+] Generated compliance report with %d controls\n", len(mappings))
}