package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
	"time"
)

// RFC 9001, Appendix A.1: keys derived from DCID 0x8394c8f03e515708.
func TestInitialKeysRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	ck, ckey := initialKeys(dcid, false)
	if hex.EncodeToString(ckey) != "1f369613dd76d5467730efcbe3b1a22d" || hex.EncodeToString(ck.iv) != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("client key %x iv %x", ckey, ck.iv)
	}
	sk, skey := initialKeys(dcid, true)
	if hex.EncodeToString(skey) != "cf3a5331653c364c88f0f379b6067e37" || hex.EncodeToString(sk.iv) != "0ac1493ca1905853b0bba03e" {
		t.Fatalf("server key %x iv %x", skey, sk.iv)
	}
}

func fakeServerHello(group uint16) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0x13, 0x01, 0)       // cipher suite, compression
	ext := []byte{0, 43, 0, 2, 3, 4}         // supported_versions
	ks := binary.BigEndian.AppendUint16(nil, group)
	ks = binary.BigEndian.AppendUint16(ks, 32)
	ks = append(ks, make([]byte, 32)...)
	ext = append(ext, 0, 51)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(ks)))
	ext = append(ext, ks...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	return append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestOpenServerInitial(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	sk, _ := initialKeys(dcid, true)
	sh := fakeServerHello(0x11ec)
	// Split the ServerHello over two CRYPTO frames in two packets, out of order.
	mk := func(off int, data []byte, pn uint32) []byte {
		f := []byte{0x02, 0, 0, 0, 0} // ACK
		f = append(f, 0x06)
		f = appendVarint(f, uint64(off))
		f = appendVarint(f, uint64(len(data)))
		f = append(f, data...)
		return sealInitial(sk, []byte{9, 9}, []byte{7, 7, 7, 7}, nil, pn, f)
	}
	cs := &cryptoStream{}
	if _, _, err := openDatagram(mk(40, sh[40:], 1), sk, cs); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := serverHelloGroup(cs.contiguous()); ok {
		t.Fatal("group found before the first fragment arrived")
	}
	if _, _, err := openDatagram(mk(0, sh[:40], 0), sk, cs); err != nil {
		t.Fatal(err)
	}
	g, ok, err := serverHelloGroup(cs.contiguous())
	if !ok || err != nil || g != 0x11ec || !isPQGroup(g) {
		t.Fatalf("group %x ok %v err %v", g, ok, err)
	}
}

func TestConnectionClose(t *testing.T) {
	sk, _ := initialKeys([]byte{1, 1, 1, 1, 1, 1, 1, 1}, true)
	f := []byte{0x1c}
	f = appendVarint(f, 0x128)
	f = append(f, 0x06, 0)
	cs := &cryptoStream{}
	_, closed, err := openDatagram(sealInitial(sk, []byte{1}, []byte{2}, nil, 0, f), sk, cs)
	if err != nil || closed != "TLS alert 40 (handshake failure)" {
		t.Fatalf("closed %q err %v", closed, err)
	}
}

func TestQUICClientHelloOffersMLKEM(t *testing.T) {
	ch, err := quicClientHello(context.Background(), "example.com", []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) < 1100 {
		t.Fatalf("ClientHello is %d bytes; expected an ML-KEM key share", len(ch))
	}
}

// A loopback QUIC "server": decrypts our Initial packets, hands the
// ClientHello to Go's TLS server and returns its ServerHello in Initial packets.
func TestProbeHTTP3Loopback(t *testing.T) {
	for _, tc := range []struct {
		curves []tls.CurveID
		want   string
		pq     bool
	}{
		{nil, "X25519MLKEM768", true},
		{[]tls.CurveID{tls.X25519}, "X25519", false},
	} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cert := selfSigned(t)
		go func() {
			buf := make([]byte, 65535)
			cs := &cryptoStream{}
			var srv *tls.QUICConn
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				dg := buf[:n]
				dl := int(dg[5])
				dcid := append([]byte(nil), dg[6:6+dl]...)
				scid := append([]byte(nil), dg[7+dl:7+dl+int(dg[6+dl])]...)
				ck, _ := initialKeys(dcid, false)
				before := len(cs.contiguous())
				if _, _, err := openDatagram(dg, ck, cs); err != nil {
					t.Error(err)
					return
				}
				all := cs.contiguous()
				if srv == nil {
					srv = tls.QUICServer(&tls.QUICConfig{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}, CurvePreferences: tc.curves, MinVersion: tls.VersionTLS13}})
					srv.SetTransportParameters([]byte{0x0f, 1, 9})
					srv.Start(context.Background())
				}
				if err := srv.HandleData(tls.QUICEncryptionLevelInitial, all[before:]); err != nil {
					t.Error(err)
					return
				}
				sk, _ := initialKeys(dcid, true)
				var pn uint32
				for {
					ev := srv.NextEvent()
					if ev.Kind == tls.QUICNoEvent {
						break
					}
					if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
						for off := 0; off < len(ev.Data); off += 900 {
							end := min(off+900, len(ev.Data))
							f := []byte{0x06}
							f = appendVarint(f, uint64(off))
							f = appendVarint(f, uint64(end-off))
							f = append(f, ev.Data[off:end]...)
							pc.WriteTo(sealInitial(sk, scid, []byte{5, 5, 5, 5}, nil, pn, f), addr)
							pn++
						}
					}
				}
			}
		}()
		_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
		ck := &Checker{Port: port, Timeout: 3 * time.Second}
		h := ck.ProbeHTTP3(context.Background(), net.ParseIP("127.0.0.1"), "example.com")
		pc.Close()
		if !h.Reached || h.Group != tc.want || h.PQ != tc.pq {
			t.Fatalf("curves %v: got %+v", tc.curves, h)
		}
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}
