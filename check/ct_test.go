package check

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverIssuers(t *testing.T) {
	root := mk(t, "Root", key(t, "p384"), nil, true, "")
	inter := mk(t, "Example P256 CA", key(t, "p256"), root, true, "")
	var leafPEM []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/ca.der":
			w.Write(inter.cert.Raw)
		case r.URL.Query().Get("d") == "77":
			w.Write(leafPEM)
		default:
			fmt.Fprint(w, `[
			 {"name_value":"a.example.test","issuer_name":"C=US, O=Example, CN=Example P256 CA","issuer_ca_id":5,"id":77,"serial_number":"01"},
			 {"name_value":"a.example.test","issuer_name":"C=US, O=Example, CN=Example P256 CA","issuer_ca_id":5,"id":78,"serial_number":"01"},
			 {"name_value":"b.example.test\n*.example.test","issuer_name":"C=US, O=Example, CN=Example P256 CA","issuer_ca_id":5,"id":79,"serial_number":"02"},
			 {"name_value":"c.example.test","issuer_name":"O=Other CA, CN=Other R1","issuer_ca_id":9,"id":80,"serial_number":"03"}]`)
		}
	}))
	defer srv.Close()
	// A leaf whose AIA points at the test server.
	k := key(t, "p384")
	tpl := mk(t, "a.example.test", k, inter, false, "a.example.test").cert
	tpl.IssuingCertificateURL = []string{srv.URL + "/ca.der"}
	der, err := x509.CreateCertificate(rand.Reader, tpl, inter.cert, k.Public(), inter.key)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	old := CTSource
	CTSource = srv.URL + "/"
	defer func() { CTSource = old }()
	d, err := Discover(context.Background(), "example.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Issuers) != 2 || d.Issuers[0].Name != "Example P256 CA" || d.Issuers[0].Certs != 2 || d.Issuers[1].Name != "Other CA Other R1" {
		t.Fatalf("issuers %+v", d.Issuers)
	}
	ck := &Checker{Guard: &Guard{AllowPrivate: true, Resolver: net.DefaultResolver}}
	ck.IssuerKeys(context.Background(), d, 6)
	if d.Issuers[0].KeyType != "ECDSA P-256" || !d.Issuers[0].IsP256 {
		t.Fatalf("issuer key %+v", d.Issuers[0])
	}
}
