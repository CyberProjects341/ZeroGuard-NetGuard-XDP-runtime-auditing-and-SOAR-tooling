package main

import (
"fmt"
"log"

"github.com/CyberProjects341/zeroguard-mesh-security/internal/ztna"
)

func main() {
proxy := ztna.New(50, ".")
decision, err := proxy.AuthorizeAndProxy(ztna.RequestContext{
ClientNodeID:    "zeroguard-node-gamma",
SourceVirtualIP: "10.100.0.30",
TargetService:   "auth-service.zeroguard.internal",
DevicePosture:   4,
RiskScore:       15,
HasValidCert:    true,
})
if err != nil {
log.Fatal(err)
}
fmt.Printf("[*] ZTNA decision: authorized=%v reason=%s\n", decision.Authorized, decision.Reason)
}