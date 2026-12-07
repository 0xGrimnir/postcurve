package check

import (
	"bufio"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDNS answers DNSKEY and DS queries for one zone with the given algorithms.
func fakeDNS(t *testing.T, zone string, alg byte) string {
	return fakeDNSRecords(t, map[string]map[uint16][][]byte{zone: {
		typeDNSKEY: {{1, 1, 3, alg, 0xAA, 0xBB}},
		typeDS:     {{0x12, 0x34, alg, 2, 0xCC}},
	}})
}

// fakeDNSRecords answers from a name -> type -> rdata table.
func fakeDNSRecords(t *testing.T, recs map[string]map[uint16][][]byte) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			end, _ := skipName(q, 12)
			qtype := binary.BigEndian.Uint16(q[end:])
			name := readName(q[12:end])
			resp := append([]byte{}, q[:end+4]...)
			binary.BigEndian.PutUint16(resp[2:], 0x8180)
			binary.BigEndian.PutUint16(resp[10:], 0) // drop OPT
			rd := recs[name][qtype]
			binary.BigEndian.PutUint16(resp[6:], uint16(len(rd)))
			for _, rdata := range rd {
				resp = append(resp, 0xC0, 12)
				resp = binary.BigEndian.AppendUint16(resp, qtype)
				resp = binary.BigEndian.AppendUint16(resp, 1)
				resp = append(resp, 0, 0, 1, 0)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
				resp = append(resp, rdata...)
			}
			pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func readName(b []byte) string {
	var parts []string
	for i := 0; i < len(b) && b[i] != 0; {
		l := int(b[i])
		parts = append(parts, string(b[i+1:i+1+l]))
		i += 1 + l
	}
	return strings.Join(parts, ".")
}

// fakeSMTP speaks just enough SMTP to offer STARTTLS.
func fakeSMTP(t *testing.T, cert tls.Certificate) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				say := func(s string) { rw.WriteString(s + "\r\n"); rw.Flush() }
				say("220 mx.test ESMTP")
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"):
						say("250-mx.test")
						say("250 STARTTLS")
					case cmd == "STARTTLS":
						say("220 go ahead")
						tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
						if tc.Handshake() != nil {
							return
						}
						r := bufio.NewReader(tc)
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if strings.HasPrefix(strings.ToUpper(l), "QUIT") {
								tc.Write([]byte("221 bye\r\n"))
								return
							}
							tc.Write([]byte("250 ok\r\n"))
						}
					case cmd == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}(c)
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func fakeSSH(t *testing.T, kex, hostkeys string) string {
	return fakeSSHFull(t, "SSH-2.0-OpenSSH_10.0", kex, hostkeys, "aes128-ctr", "hmac-sha2-256")
}

func fakeSSHFull(t *testing.T, banner, kex, hostkeys, ciphers, macs string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(banner + "\r\n"))
			payload := []byte{20}
			payload = append(payload, make([]byte, 16)...)
			for _, l := range []string{kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""} {
				payload = binary.BigEndian.AppendUint32(payload, uint32(len(l)))
				payload = append(payload, l...)
			}
			payload = append(payload, 0, 0, 0, 0, 0)
			pad := 8 - (len(payload)+5)%8
			if pad < 4 {
				pad += 8
			}
			pkt := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
			pkt = append(pkt, byte(pad))
			pkt = append(pkt, payload...)
			pkt = append(pkt, make([]byte, pad)...)
			c.Write(pkt)
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func TestDomainChecks(t *testing.T) {
	rootP384 := mk(t, "Root P384", key(t, "p384"), nil, true, "")
	interP256 := mk(t, "Inter P256", key(t, "p256"), rootP384, true, "")
	roots := x509.NewCertPool()
	roots.AddCert(rootP384.cert)

	// Mail: chain through a P-256 intermediate.
	mxKey := key(t, "p384")
	mxLeaf := mk(t, "mx.test", mxKey, interP256, false, "mx.test")
	smtpPort := fakeSMTP(t, tls.Certificate{Certificate: [][]byte{mxLeaf.cert.Raw, interP256.cert.Raw}, PrivateKey: mxKey})

	// OIDC discovery + JWKS with an ES256 key, served over HTTPS.
	webKey := key(t, "p384")
	webLeaf := mk(t, "www.example.test", webKey, rootP384, false, "www.example.test")
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{webLeaf.cert.Raw}, PrivateKey: crypto.Signer(webKey)}}})
	httpsPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"issuer":"https://example.test","jwks_uri":"https://www.example.test/jwks"}`)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"a"},{"kty":"RSA","n":"`+strings.Repeat("A", 342)+`","alg":"RS256"}]}`)
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	sshPort := fakeSSH(t, "curve25519-sha256,mlkem768x25519-sha256,ext-info-s", "ssh-ed25519,ecdsa-sha2-nistp256")

	ck := New(roots, &Guard{AllowPrivate: true, Static: map[string]net.IP{
		"example.test": net.ParseIP("127.0.0.1"), "www.example.test": net.ParseIP("127.0.0.1"), "mx.test": net.ParseIP("127.0.0.1")}})
	ck.Port, ck.SMTPPort, ck.SSHPort, ck.Timeout = httpsPort, smtpPort, sshPort, 5*time.Second
	ck.DNS = fakeDNS(t, "example.test", 13)
	ck.LookupNS = func(ctx context.Context, name string) ([]*net.NS, error) {
		if name == "example.test" {
			return []*net.NS{{Host: "ns1.example.test."}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	ck.LookupMX = func(ctx context.Context, name string) ([]*net.MX, error) {
		if name == "example.test" {
			return []*net.MX{{Host: "mx.test.", Pref: 10}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}

	rep := ck.CheckDomain(context.Background(), "www.example.test", DomainOptions{SSH: true})
	if rep.Zone != "example.test" {
		t.Fatalf("zone = %s", rep.Zone)
	}
	got := map[string]Section{}
	for _, s := range rep.Sections {
		got[s.ID] = s
		t.Logf("%-8s %-5s %s", s.ID, s.Status, s.Summary)
		for _, f := range s.Findings {
			t.Logf("         %-5s %s", f.Severity, f.Title)
		}
	}
	if d := got["dnssec"].Details.(DNSSECDetails); !d.HasP256Key || got["dnssec"].Status != "warn" {
		t.Errorf("dnssec: want P-256 warn, got %+v %s", d, got["dnssec"].Status)
	}
	md := got["mail"].Details.(MailDetails)
	if len(md.Servers) != 1 || !md.Servers[0].STARTTLS || md.Servers[0].P256CA != "affected" || md.Servers[0].HybridPQ == nil || !*md.Servers[0].HybridPQ {
		t.Errorf("mail: %+v", md.Servers)
	}
	// Signing keys live on the host itself (www.example.test is mapped to the same server).
	if got["signing"].Status != "warn" {
		t.Errorf("signing: want warn for ES256, got %s %+v", got["signing"].Status, got["signing"].Details)
	}
	if got["ssh"].Status != "pass" {
		t.Errorf("ssh: want pass, got %s", got["ssh"].Status)
	}
}

func TestParseAnswersRejectsGarbage(t *testing.T) {
	if _, _, _, err := parseAnswers([]byte{1, 2, 3}, 0, typeDNSKEY); err == nil {
		t.Fatal("expected error")
	}
}
