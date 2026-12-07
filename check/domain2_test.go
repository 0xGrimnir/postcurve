package check

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func txtRR(s string) []byte {
	var out []byte
	for len(s) > 0 {
		n := min(len(s), 255)
		out = append(out, byte(n))
		out = append(out, s[:n]...)
		s = s[n:]
	}
	return out
}

func dkimTXT(t *testing.T, bits int) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func TestCAADKIMDNSSECSizes(t *testing.T) {
	mod := make([]byte, 128)
	mod[0] = 0xC1
	rsaKey := append([]byte{1, 0, 3, 8, 3, 1, 0, 1}, mod...) // ZSK, alg 8, e=65537, 1024-bit modulus
	caa := append([]byte{0, 5}, "issueletsencrypt.org"...)
	dns := fakeDNSRecords(t, map[string]map[uint16][][]byte{
		"example.test": {
			typeDNSKEY: {rsaKey},
			typeDS:     {{0x12, 0x34, 8, 2, 0xCC}},
			typeCAA:    {caa},
		},
		"selector1._domainkey.example.test": {typeTXT: {txtRR(dkimTXT(t, 1024))}},
		"google._domainkey.example.test":    {typeTXT: {txtRR(dkimTXT(t, 2048))}},
	})
	ck := &Checker{DNS: dns, Timeout: 3 * time.Second}
	ctx := context.Background()

	ds := ck.CheckDNSSEC(ctx, "example.test")
	if d := ds.Details.(DNSSECDetails); len(d.Keys) != 1 || d.Keys[0] != "ZSK RSA/SHA-256 1024-bit" || ds.Status != "warn" {
		t.Errorf("dnssec: %+v %s", d, ds.Status)
	}
	caaS := ck.CheckCAA(ctx, "www.example.test", "example.test")
	if d := caaS.Details.(CAADetails); d.Name != "example.test" || len(d.Issue) != 1 || d.Issue[0] != "letsencrypt.org" {
		t.Errorf("caa: %+v", d)
	}
	dk := ck.CheckDKIM(ctx, "example.test")
	d := dk.Details.(DKIMDetails)
	if len(d.Keys) != 2 || dk.Status != "warn" || d.Keys[0].Selector != "google" || d.Keys[0].Bits != 2048 || d.Keys[1].Bits != 1024 {
		t.Errorf("dkim: %+v %s", d, dk.Status)
	}
}

func TestSSHWeakAndVersion(t *testing.T) {
	port := fakeSSHFull(t, "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1", "ssh-rsa,ecdsa-sha2-nistp256", "aes128-ctr,aes256-cbc", "hmac-sha2-256,hmac-sha1-96")
	ck := &Checker{SSHPort: port, Timeout: 3 * time.Second, Guard: &Guard{Static: map[string]net.IP{"s.test": net.ParseIP("127.0.0.1")}}}
	s := ck.CheckSSH(context.Background(), "s.test")
	ids := map[string]bool{}
	for _, f := range s.Findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"ssh-nopq", "ssh-weak", "ssh-kex-p256", "ssh-sha1-hostkey", "ssh-version", "ssh-p256"} {
		if !ids[want] {
			t.Errorf("missing finding %s in %+v", want, s.Findings)
		}
	}
	if d := s.Details.(*SSHDetails); d.Software != "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" || len(d.Ciphers) != 2 {
		t.Errorf("details %+v", d)
	}
}

// fakeIKE answers IKE_SA_INIT: first INVALID_KE_PAYLOAD asking for P-256,
// then a proposal with ML-KEM-768 as the additional key exchange.
func fakeIKE(t *testing.T, addke uint16) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 8192)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			// find the KE payload's group
			next, p, group := req[16], req[28:], uint16(0)
			for next != 0 && len(p) >= 4 {
				l := int(binary.BigEndian.Uint16(p[2:]))
				if next == ikeKE {
					group = binary.BigEndian.Uint16(p[4:])
				}
				next, p = p[0], p[l:]
			}
			resp := append([]byte{}, req[:8]...)
			resp = append(resp, 1, 2, 3, 4, 5, 6, 7, 8)
			var body []byte
			if group != 19 {
				resp = append(resp, ikeNotify, 0x20, 34, 0x20, 0, 0, 0, 0, 0, 0, 0, 0)
				body = []byte{0, 0, 0, 10, 0, 0, 0, 17, 0, 19}
			} else {
				ts := []ikeTransform{{tEncr, 20, 256}, {tPRF, 7, 0}, {tKE, 19, 0}}
				if addke != 0 {
					ts = append(ts, ikeTransform{tAddKE, addke, 0})
				}
				sa := encodeProposals([][]ikeTransform{ts})
				resp = append(resp, ikeSA, 0x20, 34, 0x20, 0, 0, 0, 0, 0, 0, 0, 0)
				body = append([]byte{0, 0, 0, 0}, sa...)
				binary.BigEndian.PutUint16(body[2:], uint16(len(body)))
			}
			resp = append(resp, body...)
			binary.BigEndian.PutUint32(resp[24:], uint32(len(resp)))
			pc.WriteTo(resp, addr)
		}
	}()
	return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestIKEProbe(t *testing.T) {
	ck := &Checker{IKEPort: fakeIKE(t, 36)}
	g := ck.ProbeIKE(context.Background(), net.ParseIP("127.0.0.1"), "vpn.test")
	if !g.Reached || !g.PQ || g.AddKE != "ML-KEM-768" || g.Group != "ECP-256 (P-256)" || g.Encryption != "AES-GCM-16-256" || g.PRF != "HMAC-SHA2-512" {
		t.Fatalf("got %+v", g)
	}
	ck.IKEPort = fakeIKE(t, 0)
	if g := ck.ProbeIKE(context.Background(), net.ParseIP("127.0.0.1"), "vpn.test"); g.PQ || g.AddKE != "" || g.Group == "" {
		t.Fatalf("classical: %+v", g)
	}
}

func TestServices(t *testing.T) {
	root := mk(t, "Root P256", key(t, "p256"), nil, true, "")
	k := key(t, "p384")
	leaf := mk(t, "m.test", k, root, false, "m.test")
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: k}}})
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	ServicePorts = map[string]string{"993": strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), "465": "1", "587": "1", "636": "1", "995": "1", "8443": "1"}
	defer func() { ServicePorts = map[string]string{} }()
	ck := &Checker{Roots: roots, Timeout: 3 * time.Second, Guard: &Guard{Static: map[string]net.IP{"m.test": net.ParseIP("127.0.0.1")}}}
	s := ck.CheckServices(context.Background(), "m.test")
	d := s.Details.(ServicesDetails)
	if !d.Services[0].Open || d.Services[0].Port != "993" || d.Services[0].WinRoot != "affected" || d.Services[0].HybridPQ == nil || !*d.Services[0].HybridPQ {
		t.Fatalf("services %+v", d.Services)
	}
	if s.Status != "fail" || !strings.Contains(s.Findings[0].Title, "P-256 root") {
		t.Fatalf("status %s findings %+v", s.Status, s.Findings)
	}
}
