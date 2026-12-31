package ztna

import (
"encoding/json"
"os"
"path/filepath"
)

type RequestContext struct {
ClientNodeID    string `json:"client_node_id"`
SourceVirtualIP string `json:"source_virtual_ip"`
TargetService   string `json:"target_service"`
DevicePosture   int    `json:"device_posture_score"`
RiskScore       int    `json:"risk_score"`
HasValidCert    bool   `json:"has_valid_cert"`
}

type Decision struct {
Authorized bool   `json:"authorized"`
Reason     string `json:"reason"`
}

type GatewayProxy struct {
MaxRiskAllowed int
BaseDir        string
}

func New(maxRisk int, baseDir string) *GatewayProxy {
if baseDir == "" {
baseDir = "."
}
return &GatewayProxy{
MaxRiskAllowed: maxRisk,
BaseDir:        baseDir,
}
}

func (g *GatewayProxy) AuthorizeAndProxy(req RequestContext) (Decision, error) {
decision := Decision{
Authorized: true,
Reason:     "PASSED_ZERO_TRUST_GATES",
}

switch {
case !req.HasValidCert:
decision.Authorized = false
decision.Reason = "REJECTED_INVALID_MTLS_CERTIFICATE"
case req.DevicePosture < 3:
decision.Authorized = false
decision.Reason = "REJECTED_INADEQUATE_DEVICE_POSTURE"
case req.RiskScore > g.MaxRiskAllowed:
decision.Authorized = false
decision.Reason = "REJECTED_EXCESSIVE_RISK_SCORE"
}

logDir := filepath.Join(g.BaseDir, "logs")
if err := os.MkdirAll(logDir, 0o755); err != nil {
return Decision{}, err
}
data, err := json.MarshalIndent(req, "", "  ")
if err != nil {
return Decision{}, err
}
if err := os.WriteFile(filepath.Join(logDir, "ztna_gateway_audit.json"), data, 0o644); err != nil {
return Decision{}, err
}
return decision, nil
}