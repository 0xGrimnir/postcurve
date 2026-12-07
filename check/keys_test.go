package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestZBase32WKD(t *testing.T) {
	// Example from the Web Key Directory draft: "Joe.Doe" -> "joe.doe".
	h := [20]byte{}
	copy(h[:], sha1Sum("joe.doe"))
	if got := zbase32(h[:]); got != "iy9q119eutrkn8s1mk4r39qejnbu3n5q" {
		t.Fatalf("zbase32 = %s", got)
	}
}

func TestParsePGP(t *testing.T) {
	for file, want := range map[string]string{
		"testdata/p256.asc":    "ECDSA NIST P-256|ECDH NIST P-256",
		"testdata/ed25519.gpg": "EdDSA Ed25519|ECDH Curve25519",
		"testdata/rsa2048.asc": "RSA",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := ParsePGP(b, "test")
		if err != nil {
			t.Fatal(file, err)
		}
		var got []string
		for _, k := range keys {
			got = append(got, k.Algorithm)
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: got %v", file, got)
		}
		if file == "testdata/rsa2048.asc" && keys[0].Bits != 2048 {
			t.Errorf("rsa bits %d", keys[0].Bits)
		}
		if file == "testdata/p256.asc" && (!keys[0].IsP256 || keys[1].Kind != "PGP subkey") {
			t.Errorf("p256 %+v", keys)
		}
	}
}

func sshBlob(parts ...[]byte) string {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func testAuthorizedKeys(t *testing.T) string {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pt := elliptic.Marshal(elliptic.P256(), ek.X, ek.Y)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	return fmt.Sprintf("ecdsa-sha2-nistp256 %s laptop\nssh-rsa %s\nssh-ed25519 %s\n",
		sshBlob([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), pt),
		sshBlob([]byte("ssh-rsa"), big.NewInt(int64(rk.E)).Bytes(), append([]byte{0}, rk.N.Bytes()...)),
		sshBlob([]byte("ssh-ed25519"), make([]byte, 32)))
}

func TestCheckAccountKeys(t *testing.T) {
	gpgKey, _ := os.ReadFile("testdata/p256.asc")
	ak := testAuthorizedKeys(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/octocat.keys":
			fmt.Fprint(w, ak)
		case "/octocat.gpg":
			w.Write(gpgKey)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := GitHubBase
	GitHubBase = srv.URL
	defer func() { GitHubBase = old }()

	rep, err := (&Checker{}).CheckAccountKeys(context.Background(), "github", "octocat")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Keys) != 5 || rep.Verdict != "warn" {
		t.Fatalf("keys %+v verdict %s", rep.Keys, rep.Verdict)
	}
	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.ID] = true
	}
	if !ids["keys-p256"] || !ids["keys-pgp-hndl"] || !ids["keys-rsa2048"] {
		t.Errorf("findings %+v", rep.Findings)
	}
	for _, k := range rep.Keys {
		if k.Algorithm == "RSA" && k.Bits != 2048 {
			t.Errorf("rsa bits %d", k.Bits)
		}
	}
	if _, err := (&Checker{}).CheckAccountKeys(context.Background(), "github", "nobody-here"); err == nil {
		t.Error("expected an error for a missing user")
	}
	if _, err := (&Checker{}).CheckAccountKeys(context.Background(), "github", "bad/name"); err == nil {
		t.Error("expected a validation error")
	}
}

func sha1Sum(s string) []byte {
	h := sha1.Sum([]byte(s))
	return h[:]
}

func TestCheckEmailKeys(t *testing.T) {
	gpgKey, _ := os.ReadFile("testdata/ed25519.gpg")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == "/vks/v1/by-email/e@example.test" || r.URL.Path == "/vks/v1/by-email/e@example.test" {
			w.Write(gpgKey)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := KeyserverBase
	KeyserverBase = srv.URL
	defer func() { KeyserverBase = old }()
	ck := &Checker{Port: "443", Timeout: time.Second, Guard: &Guard{Static: map[string]net.IP{}, Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, a string) (net.Conn, error) { return nil, errors.New("no dns in tests") }}}}
	rep, err := ck.CheckEmailKeys(context.Background(), "E <e@example.test>")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Keys) != 2 || rep.Keys[0].Source != "keys.openpgp.org" || rep.Verdict != "warn" {
		t.Fatalf("%+v %s", rep.Keys, rep.Verdict)
	}
}
