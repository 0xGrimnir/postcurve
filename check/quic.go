package check

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// A minimal QUIC v1 client, just far enough to read the server's choice of
// key-exchange group from its first (Initial) packet. It never completes a
// handshake or sends HTTP. Packet protection follows RFC 9001, section 5.

// H3Info is what the HTTP/3 probe learned.
type H3Info struct {
	Advertised bool   `json:"advertised"`       // Alt-Svc header offers h3
	Reached    bool   `json:"reached"`          // a QUIC server answered on UDP 443
	Group      string `json:"group,omitempty"`  // key-exchange group the server chose
	PQ         bool   `json:"pq"`               // that group is a hybrid post-quantum one
	Closed     string `json:"closed,omitempty"` // the server closed the connection with this error
	Error      string `json:"error,omitempty"`
}

var quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// TLS named groups (IANA "TLS Supported Groups").
var tlsGroupNames = map[uint16]string{
	0x0017: "P-256 (secp256r1)", 0x0018: "P-384 (secp384r1)", 0x0019: "P-521 (secp521r1)",
	0x001d: "X25519", 0x001e: "X448",
	0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
	0x0200: "ML-KEM-512", 0x0201: "ML-KEM-768", 0x0202: "ML-KEM-1024",
	0x6399: "X25519Kyber768Draft00 (obsolete)",
}

func groupName(g uint16) string {
	if n, ok := tlsGroupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("group 0x%04x", g)
}

func isPQGroup(g uint16) bool {
	switch g {
	case 0x11eb, 0x11ec, 0x11ed, 0x0200, 0x0201, 0x0202:
		return true
	}
	return false
}

type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}

// initialKeys derives the Initial packet keys for one direction from the
// client's first Destination Connection ID.
func initialKeys(dcid []byte, server bool) (*quicKeys, []byte) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicSaltV1)
	if err != nil {
		panic(err)
	}
	label := "client in"
	if server {
		label = "server in"
	}
	secret := hkdfExpandLabel(initial, label, 32)
	key := hkdfExpandLabel(secret, "quic key", 16)
	iv := hkdfExpandLabel(secret, "quic iv", 12)
	hpKey := hkdfExpandLabel(secret, "quic hp", 16)
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	hp, _ := aes.NewCipher(hpKey)
	return &quicKeys{aead: aead, iv: iv, hp: hp}, key
}

func (k *quicKeys) nonce(pn uint64) []byte {
	n := append([]byte(nil), k.iv...)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
}

func readVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("short varint")
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("short varint")
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// sealInitial builds one protected client Initial packet, padded so the
// datagram is at least 1200 bytes as RFC 9000 requires.
func sealInitial(k *quicKeys, dcid, scid, token []byte, pn uint32, frames []byte) []byte {
	hdr := []byte{0xc3, 0, 0, 0, 1} // long header, Initial, 4-byte packet number, version 1
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = appendVarint(hdr, uint64(len(token)))
	hdr = append(hdr, token...)
	headLen := len(hdr) + 2 + 4 // + 2-byte length field + packet number
	if pad := 1200 - (headLen + len(frames) + 16); pad > 0 {
		frames = append(frames, make([]byte, pad)...) // PADDING frames
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(4+len(frames)+16)|0x4000)
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	pkt := k.aead.Seal(hdr, k.nonce(uint64(pn)), frames, hdr)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

// quicClientHello asks crypto/tls for the ClientHello a QUIC client would
// send: the same key shares a current browser offers (X25519MLKEM768 first).
func quicClientHello(ctx context.Context, host string, scid []byte) ([]byte, error) {
	qc := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we never finish the handshake
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
	}})
	defer qc.Close()
	var tp []byte
	tp = appendVarint(tp, 0x0f) // initial_source_connection_id
	tp = appendVarint(tp, uint64(len(scid)))
	tp = append(tp, scid...)
	idle := appendVarint(nil, 10000)
	tp = appendVarint(tp, 0x01) // max_idle_timeout
	tp = appendVarint(tp, uint64(len(idle)))
	tp = append(tp, idle...)
	qc.SetTransportParameters(tp)
	if err := qc.Start(ctx); err != nil {
		return nil, err
	}
	var hello []byte
	for {
		ev := qc.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, ev.Data...)
		}
	}
	if len(hello) == 0 {
		return nil, errors.New("no ClientHello")
	}
	return hello, nil
}

// cryptoStream reassembles CRYPTO frame data by offset.
type cryptoStream struct {
	parts map[uint64][]byte
}

func (c *cryptoStream) add(off uint64, data []byte) {
	if c.parts == nil {
		c.parts = map[uint64][]byte{}
	}
	if _, ok := c.parts[off]; !ok {
		c.parts[off] = append([]byte(nil), data...)
	}
}

func (c *cryptoStream) contiguous() []byte {
	var out []byte
	for {
		p, ok := c.parts[uint64(len(out))]
		if !ok || len(p) == 0 {
			return out
		}
		out = append(out, p...)
	}
}

// serverHelloGroup reads the selected group from a (possibly partial)
// ServerHello or HelloRetryRequest. ok is false until enough bytes arrive.
func serverHelloGroup(b []byte) (group uint16, ok bool, err error) {
	if len(b) < 4 {
		return 0, false, nil
	}
	if b[0] != 2 {
		return 0, false, fmt.Errorf("unexpected handshake message %d", b[0])
	}
	p := b[4:]
	if len(p) < 2+32+1 {
		return 0, false, nil
	}
	p = p[34:]
	sid := int(p[0])
	if len(p) < 1+sid+2+1+2 {
		return 0, false, nil
	}
	p = p[1+sid+3:]
	p = p[2:] // extensions length
	for len(p) >= 4 {
		typ, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if typ == 51 { // key_share
			if len(p) < 6 {
				return 0, false, nil
			}
			return binary.BigEndian.Uint16(p[4:]), true, nil
		}
		if len(p) < 4+l {
			return 0, false, nil
		}
		p = p[4+l:]
	}
	if len(p) == 0 && len(b) >= 4+int(b[1])<<16|int(b[2])<<8|int(b[3]) {
		return 0, false, errors.New("no key_share in ServerHello")
	}
	return 0, false, nil
}

// parseFrames handles the frames a server Initial packet can carry.
func parseFrames(pt []byte, cs *cryptoStream) (closed string, err error) {
	for len(pt) > 0 {
		t, n, err := readVarint(pt)
		if err != nil {
			return "", err
		}
		pt = pt[n:]
		switch {
		case t == 0x00 || t == 0x01: // PADDING, PING
		case t == 0x02 || t == 0x03: // ACK
			count := 4
			for i := 0; i < count; i++ {
				v, n, err := readVarint(pt)
				if err != nil {
					return "", err
				}
				pt = pt[n:]
				if i == 2 {
					count += 2 * int(v)
				}
			}
			if t == 0x03 {
				for i := 0; i < 3; i++ {
					_, n, err := readVarint(pt)
					if err != nil {
						return "", err
					}
					pt = pt[n:]
				}
			}
		case t == 0x06: // CRYPTO
			off, n1, err := readVarint(pt)
			if err != nil {
				return "", err
			}
			l, n2, err := readVarint(pt[n1:])
			if err != nil || uint64(len(pt)) < uint64(n1+n2)+l {
				return "", errors.New("short CRYPTO frame")
			}
			cs.add(off, pt[n1+n2:uint64(n1+n2)+l])
			pt = pt[uint64(n1+n2)+l:]
		case t == 0x1c || t == 0x1d: // CONNECTION_CLOSE
			code, n, err := readVarint(pt)
			if err != nil {
				return "", err
			}
			pt = pt[n:]
			if t == 0x1c {
				if _, n, err = readVarint(pt); err != nil {
					return "", err
				}
				pt = pt[n:]
			}
			rl, n, err := readVarint(pt)
			if err != nil || uint64(len(pt)) < uint64(n)+rl {
				return closeText(code, ""), nil
			}
			return closeText(code, string(pt[n:uint64(n)+rl])), nil
		default:
			return "", fmt.Errorf("unexpected frame 0x%x", t)
		}
	}
	return "", nil
}

func closeText(code uint64, reason string) string {
	s := fmt.Sprintf("QUIC error 0x%x", code)
	if code >= 0x100 && code < 0x200 {
		alerts := map[uint64]string{40: "handshake failure", 47: "illegal parameter", 70: "protocol version", 71: "insufficient security", 80: "internal error", 109: "missing extension", 110: "unsupported extension", 112: "unrecognized name", 120: "no application protocol"}
		a := code - 0x100
		s = fmt.Sprintf("TLS alert %d", a)
		if n, ok := alerts[a]; ok {
			s += " (" + n + ")"
		}
	}
	if reason != "" {
		if len(reason) > 80 {
			reason = reason[:80]
		}
		s += ": " + reason
	}
	return s
}

// quicResponse is what one datagram from the server told us.
type quicResponse struct {
	retryToken, retrySCID []byte
	versionNeg            bool
}

// openDatagram removes protection from each Initial packet in a datagram and
// feeds its frames to cs. Handshake packets are skipped (we can't decrypt them).
func openDatagram(dg []byte, k *quicKeys, cs *cryptoStream) (quicResponse, string, error) {
	var resp quicResponse
	closed := ""
	for len(dg) > 0 {
		b0 := dg[0]
		if b0&0x80 == 0 || len(dg) < 7 {
			break
		}
		if binary.BigEndian.Uint32(dg[1:5]) == 0 {
			resp.versionNeg = true
			return resp, "", nil
		}
		ptype := (b0 >> 4) & 3
		off := 5
		dl := int(dg[off])
		off += 1 + dl
		if off >= len(dg) {
			return resp, closed, errors.New("short header")
		}
		sl := int(dg[off])
		if off+1+sl > len(dg) {
			return resp, closed, errors.New("short header")
		}
		scid := dg[off+1 : off+1+sl]
		off += 1 + sl
		if ptype == 3 { // Retry: token, then a 16-byte integrity tag
			if len(dg)-off < 16 {
				return resp, closed, errors.New("short Retry")
			}
			resp.retryToken = append([]byte(nil), dg[off:len(dg)-16]...)
			resp.retrySCID = append([]byte(nil), scid...)
			return resp, closed, nil
		}
		if ptype == 0 {
			tl, n, err := readVarint(dg[off:])
			if err != nil {
				return resp, closed, err
			}
			// Lengths come from the network: check them before using them.
			if tl > uint64(len(dg)-off-n) {
				return resp, closed, errors.New("token runs past the packet")
			}
			off += n + int(tl)
		}
		if off >= len(dg) {
			return resp, closed, errors.New("short header")
		}
		length, n, err := readVarint(dg[off:])
		if err != nil {
			return resp, closed, err
		}
		off += n
		if length > uint64(len(dg)-off) {
			return resp, closed, errors.New("short packet")
		}
		pnOff, end := off, off+int(length)
		// Room for a sample (pnOff+4..pnOff+20), the longest packet number and
		// the 16-byte AEAD tag, so every slice below stays in bounds.
		if pnOff+20 > len(dg) || end < pnOff+4+16 {
			return resp, closed, errors.New("short packet")
		}
		if ptype != 0 {
			dg = dg[end:]
			continue
		}
		mask := make([]byte, 16)
		k.hp.Encrypt(mask, dg[pnOff+4:pnOff+20])
		hdr := append([]byte(nil), dg[:pnOff]...)
		hdr[0] ^= mask[0] & 0x0f
		pnLen := int(hdr[0]&3) + 1
		var pn uint64
		for i := 0; i < pnLen; i++ {
			b := dg[pnOff+i] ^ mask[1+i]
			hdr = append(hdr, b)
			pn = pn<<8 | uint64(b)
		}
		pt, err := k.aead.Open(nil, k.nonce(pn), dg[pnOff+pnLen:end], hdr)
		if err != nil {
			return resp, closed, errors.New("couldn't decrypt the server's Initial packet")
		}
		c, err := parseFrames(pt, cs)
		if err != nil {
			return resp, closed, err
		}
		if c != "" {
			closed = c
		}
		dg = dg[end:]
	}
	return resp, closed, nil
}

// ProbeHTTP3 sends a QUIC Initial to UDP port 443 and reports the key-exchange
// group the server picks. Nil means the probe couldn't run at all.
func (ck *Checker) ProbeHTTP3(ctx context.Context, ip net.IP, host string) *H3Info {
	out := &H3Info{}
	wait := 3 * time.Second
	if ck.Timeout < wait {
		wait = ck.Timeout
	}
	d := net.Dialer{Timeout: wait}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip.String(), ck.Port))
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer conn.Close()

	dcid, scid := make([]byte, 8), make([]byte, 8)
	rand.Read(dcid)
	rand.Read(scid)
	hello, err := quicClientHello(ctx, host, scid)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	var pn uint32
	send := func(dcid, token []byte) error {
		keys, _ := initialKeys(dcid, false)
		// Split the ClientHello so each datagram stays near 1200 bytes.
		for off := 0; off < len(hello); off += 1000 {
			end := min(off+1000, len(hello))
			f := []byte{0x06}
			f = appendVarint(f, uint64(off))
			f = appendVarint(f, uint64(end-off))
			f = append(f, hello[off:end]...)
			if _, err := conn.Write(sealInitial(keys, dcid, scid, token, pn, f)); err != nil {
				return err
			}
			pn++
		}
		return nil
	}
	if err := send(dcid, nil); err != nil {
		out.Error = err.Error()
		return out
	}
	sk, _ := initialKeys(dcid, true)
	cs := &cryptoStream{}
	retried := false
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65535)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			if out.Error == "" && !out.Reached {
				out.Error = "no answer on UDP port " + ck.Port
			}
			return out
		}
		resp, closed, err := openDatagram(buf[:n], sk, cs)
		switch {
		case resp.versionNeg:
			out.Reached, out.Error = true, "the server doesn't speak QUIC version 1"
			return out
		case resp.retryToken != nil && !retried:
			retried = true
			dcid = resp.retrySCID
			sk, _ = initialKeys(dcid, true)
			if err := send(dcid, resp.retryToken); err != nil {
				out.Error = err.Error()
				return out
			}
			continue
		}
		if err != nil {
			out.Reached, out.Error = true, err.Error()
			continue
		}
		out.Reached = true
		if g, ok, gerr := serverHelloGroup(cs.contiguous()); ok {
			out.Group, out.PQ, out.Error = groupName(g), isPQGroup(g), ""
			return out
		} else if gerr != nil {
			out.Error = gerr.Error()
			return out
		}
		if closed != "" {
			out.Closed, out.Error = closed, ""
			return out
		}
	}
	return out
}
