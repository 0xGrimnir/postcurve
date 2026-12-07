package check

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func key(t *testing.T, kind string) crypto.Signer {
	switch kind {
	case "p256":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return k
	case "p384":
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		return k
	case "rsa2048":
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		return k
	}
	t.Fatal("kind")
	return nil
}

var serial int64 = 1

func mk(t *testing.T, cn string, k crypto.Signer, parent *ca, isCA bool, dns string) *ca {
	serial++
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test " + cn}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.DNSNames = []string{dns}
	}
	pc, pk := tpl, k
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pc, k.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{c, k}
}

func serve(t *testing.T, chain []*ca, leafKey crypto.Signer, cfg func(*tls.Config)) string {
	var raw [][]byte
	for _, c := range chain {
		raw = append(raw, c.cert.Raw)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{{Certificate: raw, PrivateKey: leafKey}}}
	if cfg != nil {
		cfg(tc)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tc)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.27.0")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func TestScenarios(t *testing.T) {
	rootP384 := mk(t, "Root P384", key(t, "p384"), nil, true, "")
	rootP256 := mk(t, "Root P256", key(t, "p256"), nil, true, "")
	interP256 := mk(t, "Inter P256", key(t, "p256"), rootP384, true, "")
	interP384 := mk(t, "Inter P384", key(t, "p384"), rootP384, true, "")
	interUnderP256Root := mk(t, "Inter P384 under P256 root", key(t, "p384"), rootP256, true, "")

	roots := x509.NewCertPool()
	roots.AddCert(rootP384.cert)
	roots.AddCert(rootP256.cert)

	type sc struct {
		name, host string
		chain      func() ([]*ca, crypto.Signer)
		cfg        func(*tls.Config)
		wantP256   string
		wantPQ     bool
		wantWin    string
	}
	cases := []sc{
		{"served P-256 intermediate, P-256 leaf, PQ on", "a.test", func() ([]*ca, crypto.Signer) {
			k := key(t, "p256")
			return []*ca{mk(t, "a.test", k, interP256, false, "a.test"), interP256}, k
		}, nil, "affected", true, "ok"},
		{"all P-384, PQ off", "b.test", func() ([]*ca, crypto.Signer) {
			k := key(t, "p384")
			return []*ca{mk(t, "b.test", k, interP384, false, "b.test"), interP384}, k
		}, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }, "clear", false, "ok"},
		{"TLS 1.2 only, RSA-2048 leaf", "c.test", func() ([]*ca, crypto.Signer) {
			k := key(t, "rsa2048")
			return []*ca{mk(t, "c.test", k, interP384, false, "c.test"), interP384}, k
		}, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }, "clear", false, "ok"},
		{"unserved P-256 root", "d.test", func() ([]*ca, crypto.Signer) {
			k := key(t, "p384")
			return []*ca{mk(t, "d.test", k, interUnderP256Root, false, "d.test"), interUnderP256Root}, k
		}, nil, "affected", true, "blocked"},
	}
	for _, c := range cases {
		chain, k := c.chain()
		port := serve(t, chain, k, c.cfg)
		ck := &Checker{Roots: roots, Port: port, Timeout: 5 * time.Second,
			Guard: &Guard{Static: map[string]net.IP{c.host: net.ParseIP("127.0.0.1")}}}
		r := ck.Check(context.Background(), c.host)
		if os.Getenv("SHOW") != "" {
			b, _ := json.MarshalIndent(r, "", "  ")
			t.Logf("%s\n%s", c.name, b)
		}
		if r.P256CA != c.wantP256 {
			t.Errorf("%s: P256CA=%s want %s (err=%s)", c.name, r.P256CA, c.wantP256, r.Error)
		}
		if r.HybridPQ == nil || *r.HybridPQ != c.wantPQ {
			t.Errorf("%s: HybridPQ=%v want %v", c.name, r.HybridPQ, c.wantPQ)
		}
		if len(r.Platforms) != 3 || r.Platforms[0].Name != "Windows" || r.Platforms[0].Status != c.wantWin {
			t.Errorf("%s: platforms %+v, want Windows %s", c.name, r.Platforms, c.wantWin)
		}
		if c.cfg == nil && (len(r.Versions) == 0 || r.Versions[0] != "TLS 1.3") {
			t.Errorf("%s: versions %v", c.name, r.Versions)
		}
		t.Logf("%-45s verdict=%-5s p256ca=%-8s tls=%s server=%q summary=%q", c.name, r.Verdict, r.P256CA, r.TLSVer, r.Server, r.Summary)
	}
}

func TestNormalize(t *testing.T) {
	ok := map[string]string{"https://Example.com/path?x": "example.com", "www.example.co.uk:443": "www.example.co.uk", "example.com.": "example.com"}
	for in, want := range ok {
		if got, err := NormalizeHost(in); err != nil || got != want {
			t.Errorf("%q -> %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "example.com:22", "exa mple.com", "", "[::1]"} {
		if _, err := NormalizeHost(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	for _, ip := range []string{"10.1.2.3", "127.0.0.1", "169.254.169.254", "::1", "fd00::1", "100.64.1.1"} {
		if isPublic(net.ParseIP(ip)) {
			t.Errorf("%s should be blocked", ip)
		}
	}
	if !isPublic(net.ParseIP("1.1.1.1")) {
		t.Error("1.1.1.1 should be public")
	}
}

func TestGroupsAndVersions(t *testing.T) {
	root := mk(t, "Root", key(t, "p384"), nil, true, "")
	k := key(t, "p384")
	leaf := mk(t, "g.test", k, root, false, "g.test")
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	port := serve(t, []*ca{leaf}, k, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		c.MinVersion = tls.VersionTLS12
	})
	ck := &Checker{Roots: roots, Port: port, Timeout: 5 * time.Second, Guard: &Guard{Static: map[string]net.IP{"g.test": net.ParseIP("127.0.0.1")}}}
	r := ck.Check(context.Background(), "g.test")
	got := strings.Join(r.Groups, ",")
	if got != "X25519,P-256 (secp256r1)" {
		t.Errorf("groups = %q", got)
	}
	if strings.Join(r.Versions, ",") != "TLS 1.3,TLS 1.2" {
		t.Errorf("versions = %v", r.Versions)
	}
	if r.HTTP3 == nil || r.HTTP3.Reached {
		t.Errorf("http3 = %+v (nothing listens on UDP)", r.HTTP3)
	}
}

func TestCheckChain(t *testing.T) {
	rootP256 := mk(t, "Root P256", key(t, "p256"), nil, true, "")
	inter := mk(t, "Inter P384", key(t, "p384"), rootP256, true, "")
	leaf := mk(t, "chain.test", key(t, "p256"), inter, false, "chain.test")
	roots := x509.NewCertPool()
	roots.AddCert(rootP256.cert)
	ck := &Checker{Roots: roots}
	var b strings.Builder
	for _, c := range []*ca{inter, leaf} { // pasted out of order
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
	}
	r, err := ck.CheckChain(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "chain.test" || r.P256CA != "affected" || r.Platforms[0].Status != "blocked" || r.Verdict != "fail" {
		t.Fatalf("got host=%s p256=%s platforms=%+v verdict=%s", r.Host, r.P256CA, r.Platforms, r.Verdict)
	}
	for _, f := range r.Findings {
		if f.ID == "pqkex" {
			t.Error("a pasted chain shouldn't report key exchange")
		}
	}
	if _, err := ck.CheckChain("not a cert"); err == nil {
		t.Error("expected an error for junk input")
	}
}

func TestDefaultGroupAndHRR(t *testing.T) {
	root := mk(t, "Root", key(t, "p384"), nil, true, "")
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	for _, tc := range []struct {
		prefs []tls.CurveID
		group string
		hrr   bool
		pqkex string
	}{
		{nil, "X25519MLKEM768", false, "pass"},
		{[]tls.CurveID{tls.X25519}, "X25519", false, "warn"},
		{[]tls.CurveID{tls.CurveP256}, "P-256 (secp256r1)", true, "warn"},
	} {
		k := key(t, "p384")
		leaf := mk(t, "h.test", k, root, false, "h.test")
		port := serve(t, []*ca{leaf}, k, func(c *tls.Config) { c.CurvePreferences = tc.prefs })
		ck := &Checker{Roots: roots, Port: port, Timeout: 5 * time.Second, Guard: &Guard{Static: map[string]net.IP{"h.test": net.ParseIP("127.0.0.1")}}}
		r := ck.Check(context.Background(), "h.test")
		sev := ""
		for _, f := range r.Findings {
			if f.ID == "pqkex" {
				sev = f.Severity
			}
		}
		if r.DefaultGroup != tc.group || r.HRR != tc.hrr || sev != tc.pqkex {
			t.Errorf("prefs %v: group=%q hrr=%v pqkex=%s", tc.prefs, r.DefaultGroup, r.HRR, sev)
		}
	}
}

func TestPartialPQ(t *testing.T) {
	yes, no := true, false
	r := &Result{HybridPQ: &yes, DefaultPQ: &no, DefaultGroup: "X25519", TLSVer: "TLS 1.3"}
	var got []Finding
	(&Checker{}).evaluateConnection(r, func(f Finding) { got = append(got, f) })
	if got[0].ID != "pqkex" || got[0].Severity != "warn" || !strings.Contains(got[0].Title, "not chosen by default") {
		t.Fatalf("got %+v", got[0])
	}
}
