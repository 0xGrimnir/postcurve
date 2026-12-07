package check

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"
)

// A tiny DNS client for the two record types the standard library can't
// query (DNSKEY and DS). Keeps PostCurve free of third-party dependencies.

const (
	typeDS     = 43
	typeDNSKEY = 48
)

type rr struct {
	Type uint16
	Data []byte
}

// DNSServer returns the resolver to query: $POSTCURVE_RESOLVER, else the first
// nameserver in /etc/resolv.conf, else 1.1.1.1.
func DNSServer() string {
	if v := os.Getenv("POSTCURVE_RESOLVER"); v != "" {
		if _, _, err := net.SplitHostPort(v); err != nil {
			v = net.JoinHostPort(v, "53")
		}
		return v
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				return net.JoinHostPort(f[1], "53")
			}
		}
	}
	return "1.1.1.1:53"
}

func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT (EDNS0 OPT)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, errors.New("bad name")
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT RR: root name, type 41, UDP size 4096, DO bit set
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 41)
	b = binary.BigEndian.AppendUint16(b, 4096)
	b = append(b, 0, 0, 0x80, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	return b, nil
}

func skipName(msg []byte, off int) (int, error) {
	for i := 0; i < 128; i++ {
		if off >= len(msg) {
			return 0, errors.New("short message")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
	return 0, errors.New("name too long")
}

// parseAnswers returns answer records of the wanted type, plus rcode and the TC bit.
func parseAnswers(msg []byte, id uint16, want uint16) ([]rr, int, bool, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id {
		return nil, 0, false, errors.New("bad response")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	tc := flags&0x0200 != 0
	rcode := int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, rcode, tc, err
		}
		off += 4
	}
	var out []rr
	for i := 0; i < an; i++ {
		if off, err = skipName(msg, off); err != nil {
			return nil, rcode, tc, err
		}
		if off+10 > len(msg) {
			return nil, rcode, tc, errors.New("short record")
		}
		t := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, rcode, tc, errors.New("short rdata")
		}
		if t == want {
			out = append(out, rr{Type: t, Data: msg[off : off+rdlen]})
		}
		off += rdlen
	}
	return out, rcode, tc, nil
}

// queryDNS asks server for name/qtype over UDP, retrying over TCP if truncated.
func queryDNS(ctx context.Context, server, name string, qtype uint16) ([]rr, int, error) {
	id := uint16(rand.UintN(65535))
	q, err := buildQuery(id, name, qtype)
	if err != nil {
		return nil, 0, err
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	out, rcode, tc, err := parseAnswers(buf[:n], id, qtype)
	if err != nil || !tc {
		return out, rcode, err
	}
	// Truncated: retry over TCP.
	tconn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, 0, err
	}
	defer tconn.Close()
	_ = tconn.SetDeadline(time.Now().Add(5 * time.Second))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := tconn.Write(append(frame, q...)); err != nil {
		return nil, 0, err
	}
	var lb [2]byte
	if _, err := readFull(tconn, lb[:]); err != nil {
		return nil, 0, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := readFull(tconn, resp); err != nil {
		return nil, 0, err
	}
	out, rcode, _, err = parseAnswers(resp, id, qtype)
	return out, rcode, err
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
