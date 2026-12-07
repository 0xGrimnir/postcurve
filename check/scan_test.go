package check

import (
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestScanPath(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	write("main.go", "package main\n\nimport \"crypto/elliptic\"\n\nvar c = elliptic.P256()\n")
	write("conf/nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\nssl_protocols TLSv1.3;\n")
	write("conf/ok.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n")
	write("go.mod", "module x\n\ngo 1.22\n")
	write(".env", "SECRET=prime256v1\n")
	write("node_modules/x/index.js", "const c = 'prime256v1'\n")
	root := mk(t, "P256 Root", key(t, "p256"), nil, true, "")
	write("certs/root.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})))
	// A real Go binary: this test binary.
	exe, _ := os.Executable()
	src, _ := os.Open(exe)
	dst, _ := os.Create(filepath.Join(dir, "bin", "app"))
	if dst == nil {
		os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
		dst, _ = os.Create(filepath.Join(dir, "bin", "app"))
	}
	io.Copy(dst, src)
	src.Close()
	dst.Close()

	rep, err := ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, h := range rep.Hits {
		rules[h.Rule]++
		if h.File == ".env" || filepath.Dir(h.File) == "node_modules/x" {
			t.Errorf("scanned a skipped file: %+v", h)
		}
	}
	for rule, n := range map[string]int{"p256-go": 1, "p256-curve": 1, "tls-groups": 1, "pq": 2, "go-version": 1, "p256-root": 1} {
		if rules[rule] != n {
			t.Errorf("rule %s: %d hits, want %d (all: %v)", rule, rules[rule], n, rules)
		}
	}
	if rep.Hits[0].Severity != "fail" {
		t.Errorf("first hit should be the worst: %+v", rep.Hits[0])
	}
}
