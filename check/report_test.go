package check

import (
	"strings"
	"testing"
	"time"
)

func TestReportHTMLRenders(t *testing.T) {
	yes, no := true, false
	ready := &Result{Host: "ready.example", Verdict: "pass", Summary: "Ready.", HybridPQ: &yes, DefaultPQ: &yes,
		Versions: []string{"TLS 1.3"}, DefaultGroup: "X25519MLKEM768",
		Served:    []CertInfo{{Subject: "ready.example", KeyType: "RSA 2048", NotAfter: time.Now().AddDate(0, 3, 0), SHA256: "ab"}},
		Platforms: []Platform{{Name: "Windows", Status: "ok"}, {Name: "Google Chrome", Status: "ok"}}}
	bad := &Result{Host: "bad.example", Verdict: "fail", Summary: "Action required.", HybridPQ: &yes, DefaultPQ: &no,
		Served:    []CertInfo{{Subject: "bad.example", KeyType: "ECDSA P-256", IsP256: true}, {Subject: "CA <E1>", KeyType: "ECDSA P-256", IsP256: true, IsCA: true}},
		Findings:  []Finding{{Severity: "fail", Title: "Chains to a P-256 CA", Fix: []string{"Run `certbot renew`"}}},
		Platforms: []Platform{{Name: "Windows", Status: "at-risk"}, {Name: "Google Chrome", Status: "blocked"}}}
	broken := &Result{Host: "down.example", Verdict: "error", Error: "connection refused"}
	domains := []*DomainReport{{Host: "bad.example", Sections: []Section{{ID: "caa", Title: "CAA records", Status: "warn", Summary: "None set."}}}}

	h, err := ReportHTML([]*Result{ready, bad, broken}, domains, "https://postcurve.dev")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Action needed", "Couldn&#39;t check", "Not default", "CAA records",
		"<code>certbot renew</code>", "CA &lt;E1&gt;", "3 sites</h1>"} {
		if !strings.Contains(h, want) {
			t.Errorf("report is missing %q", want)
		}
	}
	if strings.Contains(h, "setTimeout(print") {
		t.Error("auto-print script without the option")
	}
	h, _ = ReportHTMLWith([]*Result{ready}, nil, "https://postcurve.dev", ReportOptions{AutoPrint: true})
	if !strings.Contains(h, "setTimeout(print") || strings.Contains(h, "sites</h1>") {
		t.Error("single report with auto-print rendered wrong")
	}
}
