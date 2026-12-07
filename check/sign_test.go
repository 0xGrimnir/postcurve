package check

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sign.key")
	s, err := LoadOrCreateSigner(path, "https://api.postcurve.dev")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := LoadOrCreateSigner(path, "https://api.postcurve.dev")
	if err != nil || s2.kid != s.kid {
		t.Fatal("key didn't persist")
	}
	jws, err := s.Sign("example.com", "https", map[string]string{"verdict": "pass"})
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(s.JWKS())
	a, err := VerifyJWS(jws, jwks)
	if err != nil || a.Subject != "example.com" || !strings.Contains(string(a.Result), "pass") {
		t.Fatalf("verify: %v %+v", err, a)
	}
	parts := strings.Split(jws, ".")
	tampered := parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"evil.com"}`)) + "." + parts[2]
	if _, err := VerifyJWS(tampered, jwks); err == nil {
		t.Fatal("tampered JWS verified")
	}
}

func TestFixStepsAndCBOM(t *testing.T) {
	need := FixNeeds{CA: true, PQ: true}
	for _, s := range FixServers {
		steps := FixSteps(s.ID, "shop.example.com", need)
		if len(steps) == 0 {
			t.Errorf("%s: no steps", s.ID)
		}
	}
	if !strings.Contains(FixSteps("cloudfront", "shop.example.com", need)[0].Code, "EC_secp384r1") {
		t.Error("cloudfront step")
	}
	yes := true
	r := &Result{Host: "a.test", Verdict: "warn", TLSVer: "TLS 1.3", HybridPQ: &yes, Groups: []string{"X25519MLKEM768", "X25519"},
		Served: []CertInfo{{Subject: "a.test", Issuer: "CA", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA384", SHA256: "aa"}, {Subject: "CA", Issuer: "Root", KeyType: "ECDSA P-384", SigAlg: "ECDSA-SHA384", SHA256: "bb", IsCA: true}}}
	bom := BuildCBOM([]*Result{r}, nil, "test")
	b, _ := json.Marshal(bom)
	for _, want := range []string{`"specVersion":"1.6"`, `"assetType":"certificate"`, `"name":"X25519MLKEM768"`, `"primitive":"kem"`, `"nistQuantumSecurityLevel":3`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("CBOM missing %s", want)
		}
	}
}
