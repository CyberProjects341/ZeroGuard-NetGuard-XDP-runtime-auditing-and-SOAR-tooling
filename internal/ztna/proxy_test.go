package ztna

import "testing"

func TestAuthorizeAndProxy(t *testing.T) {
proxy := New(50, t.TempDir())

tests := []struct {
name     string
req      RequestContext
wantAuth bool
wantCode string
}{
{
name:     "allowed",
req:      RequestContext{ClientNodeID: "n1", DevicePosture: 4, RiskScore: 15, HasValidCert: true},
wantAuth: true,
wantCode: "PASSED_ZERO_TRUST_GATES",
},
{
name:     "missing_cert",
req:      RequestContext{ClientNodeID: "n2", DevicePosture: 4, RiskScore: 10, HasValidCert: false},
wantAuth: false,
wantCode: "REJECTED_INVALID_MTLS_CERTIFICATE",
},
{
name:     "low_posture",
req:      RequestContext{ClientNodeID: "n3", DevicePosture: 2, RiskScore: 10, HasValidCert: true},
wantAuth: false,
wantCode: "REJECTED_INADEQUATE_DEVICE_POSTURE",
},
{
name:     "high_risk",
req:      RequestContext{ClientNodeID: "n4", DevicePosture: 4, RiskScore: 80, HasValidCert: true},
wantAuth: false,
wantCode: "REJECTED_EXCESSIVE_RISK_SCORE",
},
}

for _, tc := range tests {
t.Run(tc.name, func(t *testing.T) {
got, err := proxy.AuthorizeAndProxy(tc.req)
if err != nil {
t.Fatalf("AuthorizeAndProxy: %v", err)
}
if got.Authorized != tc.wantAuth || got.Reason != tc.wantCode {
t.Fatalf("got %+v, want auth=%v reason=%s", got, tc.wantAuth, tc.wantCode)
}
})
}
}