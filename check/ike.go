package check

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// A one-message IKEv2 probe: send IKE_SA_INIT offering classical key exchange
// plus ML-KEM as an additional key exchange (RFC 9370), and read what the VPN
// gateway chooses. No keys are derived and no tunnel is set up.

const (
	ikeSA     = 33
	ikeKE     = 34
	ikeNonce  = 40
	ikeNotify = 41

	tEncr  = 1
	tPRF   = 2
	tInteg = 3
	tKE    = 4
	tAddKE = 6 // ADDKE1 (RFC 9370)
)

var ikeGroupNames = map[uint16]string{
	0: "none", 1: "MODP-768", 2: "MODP-1024", 5: "MODP-1536", 14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
	19: "ECP-256 (P-256)", 20: "ECP-384 (P-384)", 21: "ECP-521 (P-521)", 31: "Curve25519", 32: "Curve448",
	35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024",
}
var ikeEncrNames = map[uint16]string{3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 18: "AES-CCM-16", 20: "AES-GCM-16", 28: "ChaCha20-Poly1305"}
var ikePRFNames = map[uint16]string{1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384", 7: "HMAC-SHA2-512"}
var ikeIntegNames = map[uint16]string{1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}

func nameOr(m map[uint16]string, id uint16) string {
	if n, ok := m[id]; ok {
		return n
	}
	return fmt.Sprintf("#%d", id)
}

// VPNGateway is what the IKEv2 probe learned about one host.
type VPNGateway struct {
	Host       string `json:"host"`
	Reached    bool   `json:"reached"`
	Encryption string `json:"encryption,omitempty"`
	PRF        string `json:"prf,omitempty"`
	Integrity  string `json:"integrity,omitempty"`
	Group      string `json:"group,omitempty"`
	GroupID    uint16 `json:"groupId,omitempty"`
	AddKE      string `json:"additionalKeyExchange,omitempty"` // e.g. ML-KEM-768
	PQ         bool   `json:"pq"`
	Note       string `json:"note,omitempty"`
}

type ikeTransform struct {
	typ    byte
	id     uint16
	keyLen uint16
}

func encodeProposals(props [][]ikeTransform) []byte {
	var sa []byte
	for pi, ts := range props {
		var body []byte
		for ti, t := range ts {
			tb := []byte{3, 0, 0, 0, t.typ, 0, 0, 0}
			if ti == len(ts)-1 {
				tb[0] = 0
			}
			binary.BigEndian.PutUint16(tb[6:], t.id)
			if t.keyLen > 0 {
				tb = append(tb, 0x80, 0x0e, byte(t.keyLen>>8), byte(t.keyLen))
			}
			binary.BigEndian.PutUint16(tb[2:], uint16(len(tb)))
			body = append(body, tb...)
		}
		p := []byte{2, 0, 0, 0, byte(pi + 1), 1, 0, byte(len(ts))}
		if pi == len(props)-1 {
			p[0] = 0
		}
		p = append(p, body...)
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		sa = append(sa, p...)
	}
	return sa
}

func ikeProposals() [][]ikeTransform {
	kes := []ikeTransform{{tKE, 31, 0}, {tKE, 19, 0}, {tKE, 20, 0}, {tKE, 21, 0}, {tKE, 14, 0}, {tKE, 15, 0}, {tKE, 2, 0}}
	addke := []ikeTransform{{tAddKE, 36, 0}, {tAddKE, 37, 0}, {tAddKE, 35, 0}, {tAddKE, 0, 0}}
	aead := append([]ikeTransform{{tEncr, 20, 256}, {tEncr, 20, 128}, {tPRF, 7, 0}, {tPRF, 6, 0}, {tPRF, 5, 0}}, kes...)
	cbc := append([]ikeTransform{{tEncr, 12, 256}, {tEncr, 12, 128}, {tEncr, 3, 0}, {tPRF, 5, 0}, {tPRF, 6, 0}, {tPRF, 7, 0}, {tPRF, 2, 0},
		{tInteg, 12, 0}, {tInteg, 13, 0}, {tInteg, 14, 0}, {tInteg, 2, 0}}, kes...)
	// Proposals with ML-KEM first; then the same without, for gateways that
	// predate RFC 9370 and reject proposals containing transform types they don't know.
	return [][]ikeTransform{
		append(append([]ikeTransform{}, aead...), addke...),
		append(append([]ikeTransform{}, cbc...), addke...),
		aead,
		cbc,
	}
}

func ikePublicKey(group uint16) ([]byte, error) {
	var c ecdh.Curve
	switch group {
	case 31:
		c = ecdh.X25519()
	case 19:
		c = ecdh.P256()
	case 20:
		c = ecdh.P384()
	case 21:
		c = ecdh.P521()
	default:
		return nil, fmt.Errorf("group %d not supported by the probe", group)
	}
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := k.PublicKey().Bytes()
	if group != 31 {
		pub = pub[1:] // RFC 5903: x || y, without the 0x04 prefix
	}
	return pub, nil
}

func buildIKESAInit(spi []byte, group uint16, cookie []byte) ([]byte, error) {
	pub, err := ikePublicKey(group)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	type pl struct {
		typ  byte
		body []byte
	}
	var pls []pl
	if cookie != nil {
		n := []byte{0, 0, 0x40, 0x06} // protocol 0, no SPI, COOKIE (16390)
		pls = append(pls, pl{ikeNotify, append(n, cookie...)})
	}
	ke := binary.BigEndian.AppendUint16(nil, group)
	ke = append(ke, 0, 0)
	ke = append(ke, pub...)
	pls = append(pls, pl{ikeSA, encodeProposals(ikeProposals())}, pl{ikeKE, ke}, pl{ikeNonce, nonce})

	msg := make([]byte, 28)
	copy(msg, spi)
	msg[16] = pls[0].typ
	msg[17] = 0x20 // IKEv2
	msg[18] = 34   // IKE_SA_INIT
	msg[19] = 0x08 // initiator
	for i, p := range pls {
		next := byte(0)
		if i+1 < len(pls) {
			next = pls[i+1].typ
		}
		h := []byte{next, 0, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(4+len(p.body)))
		msg = append(msg, h...)
		msg = append(msg, p.body...)
	}
	binary.BigEndian.PutUint32(msg[24:], uint32(len(msg)))
	return msg, nil
}

type ikeReply struct {
	chosen     map[byte]uint16
	keyLen     uint16
	invalidKE  uint16
	cookie     []byte
	noProposal bool
	notifies   []uint16
}

func parseIKEReply(msg, spi []byte) (*ikeReply, error) {
	if len(msg) < 28 || string(msg[:8]) != string(spi) {
		return nil, errors.New("not a reply to our probe")
	}
	if msg[18] != 34 || msg[19]&0x20 == 0 {
		return nil, errors.New("unexpected IKE message")
	}
	r := &ikeReply{chosen: map[byte]uint16{}}
	next := msg[16]
	p := msg[28:]
	for next != 0 && len(p) >= 4 {
		l := int(binary.BigEndian.Uint16(p[2:]))
		if l < 4 || l > len(p) {
			return nil, errors.New("bad payload length")
		}
		body := p[4:l]
		switch next {
		case ikeSA:
			if len(body) >= 8 {
				n := int(body[7])
				ts := body[8+int(body[6]):]
				for i := 0; i < n && len(ts) >= 8; i++ {
					tl := int(binary.BigEndian.Uint16(ts[2:]))
					if tl < 8 || tl > len(ts) {
						break
					}
					r.chosen[ts[4]] = binary.BigEndian.Uint16(ts[6:])
					if ts[4] == tEncr && tl >= 12 && binary.BigEndian.Uint16(ts[8:]) == 0x800e {
						r.keyLen = binary.BigEndian.Uint16(ts[10:])
					}
					ts = ts[tl:]
				}
			}
		case ikeNotify:
			if len(body) >= 4 {
				spiSize := int(body[1])
				typ := binary.BigEndian.Uint16(body[2:])
				data := body[min(4+spiSize, len(body)):]
				r.notifies = append(r.notifies, typ)
				switch typ {
				case 14:
					r.noProposal = true
				case 17:
					if len(data) >= 2 {
						r.invalidKE = binary.BigEndian.Uint16(data)
					}
				case 16390:
					r.cookie = append([]byte(nil), data...)
				}
			}
		}
		next = p[0]
		p = p[l:]
	}
	return r, nil
}

// ProbeIKE sends IKE_SA_INIT to UDP port 500 and reports what was chosen.
func (ck *Checker) ProbeIKE(ctx context.Context, ip net.IP, host string) VPNGateway {
	g := VPNGateway{Host: host}
	port := ck.IKEPort
	if port == "" {
		port = "500"
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		g.Note = err.Error()
		return g
	}
	defer conn.Close()
	spi := make([]byte, 8)
	rand.Read(spi)
	group := uint16(31)
	var cookie []byte
	buf := make([]byte, 8192)
	for attempt := 0; attempt < 3; attempt++ {
		msg, err := buildIKESAInit(spi, group, cookie)
		if err != nil {
			g.Note = err.Error()
			return g
		}
		var rep *ikeReply
		for try := 0; try < 2 && rep == nil; try++ { // UDP: one resend
			conn.Write(msg)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				continue
			}
			rep, _ = parseIKEReply(buf[:n], spi)
		}
		if rep == nil {
			if !g.Reached {
				g.Note = "no answer on UDP port " + port
			}
			return g
		}
		g.Reached = true
		switch {
		case rep.cookie != nil && cookie == nil:
			cookie = rep.cookie
			continue
		case rep.invalidKE != 0:
			g.GroupID, g.Group = rep.invalidKE, nameOr(ikeGroupNames, rep.invalidKE)
			if _, err := ikePublicKey(rep.invalidKE); err != nil || group == rep.invalidKE {
				g.Note = "The gateway wants key exchange group " + g.Group + "; the probe can't offer it, so the post-quantum answer is unknown."
				return g
			}
			group = rep.invalidKE
			continue
		case rep.noProposal:
			g.Note = "The gateway rejected every proposal (NO_PROPOSAL_CHOSEN). It may only accept configured peers or older algorithms."
			return g
		}
		if len(rep.chosen) == 0 {
			g.Note = "The gateway answered without choosing a proposal."
			return g
		}
		g.Encryption = nameOr(ikeEncrNames, rep.chosen[tEncr])
		if rep.keyLen > 0 {
			g.Encryption += fmt.Sprintf("-%d", rep.keyLen)
		}
		g.PRF = nameOr(ikePRFNames, rep.chosen[tPRF])
		if id, ok := rep.chosen[tInteg]; ok {
			g.Integrity = nameOr(ikeIntegNames, id)
		}
		g.GroupID = rep.chosen[tKE]
		g.Group = nameOr(ikeGroupNames, g.GroupID)
		if a, ok := rep.chosen[tAddKE]; ok && a != 0 {
			g.AddKE = nameOr(ikeGroupNames, a)
			g.PQ = a >= 35 && a <= 37
		}
		return g
	}
	return g
}

// VPNDetails is what the VPN section reports.
type VPNDetails struct {
	Tried    []string     `json:"namesTried"`
	Gateways []VPNGateway `json:"gateways,omitempty"`
}

var vpnLabels = []string{"vpn", "vpn1", "vpn2", "remote", "ipsec", "gateway", "gw", "access", "ra"}

// CheckVPN looks for IKEv2 VPN gateways at common names in the zone.
func (ck *Checker) CheckVPN(ctx context.Context, zone string) Section {
	s := Section{ID: "vpn", Title: "VPN gateways (IKEv2)", Findings: []Finding{}}
	d := VPNDetails{}
	type cand struct {
		name string
		ip   net.IP
	}
	var mu sync.Mutex
	var found []cand
	var wg sync.WaitGroup
	for _, l := range vpnLabels {
		name := l + "." + zone
		d.Tried = append(d.Tried, name)
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			defer func() { recovered("VPN name lookup", recover()) }()
			if ip, err := ck.Guard.Resolve(ctx, name); err == nil {
				mu.Lock()
				found = append(found, cand{name, ip})
				mu.Unlock()
			}
		}(name)
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool { return found[i].name < found[j].name })
	seen := map[string]bool{}
	var uniq []cand
	for _, c := range found {
		if !seen[c.ip.String()] && len(uniq) < 3 {
			seen[c.ip.String()] = true
			uniq = append(uniq, c)
		}
	}
	d.Gateways = make([]VPNGateway, len(uniq))
	for i, c := range uniq {
		wg.Add(1)
		go func(i int, c cand) {
			defer wg.Done()
			defer func() {
				if recovered("IKEv2 probe", recover()) {
					d.Gateways[i] = VPNGateway{Host: c.name, Note: "the probe failed unexpectedly"}
				}
			}()
			d.Gateways[i] = ck.ProbeIKE(ctx, c.ip, c.name)
		}(i, c)
	}
	wg.Wait()
	s.Details = d
	reached := 0
	for _, g := range d.Gateways {
		if !g.Reached {
			continue
		}
		reached++
		switch {
		case g.PQ:
			s.Findings = append(s.Findings, Finding{ID: "vpn-pq", Severity: "pass",
				Title:  g.Host + " negotiates " + g.Group + " + " + g.AddKE,
				Detail: "The gateway accepted ML-KEM as an additional key exchange (RFC 9370), so tunnels are protected against record-now, decrypt-later attacks."})
		case g.Encryption != "":
			s.Findings = append(s.Findings, Finding{ID: "vpn-nopq", Severity: "warn",
				Title:  g.Host + " uses " + g.Group + " key exchange with no post-quantum addition",
				Detail: "Recorded VPN traffic could be decrypted later. The gateway chose " + strings.Join(nonEmpty(g.Encryption, g.PRF, g.Integrity), ", ") + ".",
				Fix:    []string{"Enable ML-KEM as an additional key exchange (RFC 9370), for example `ke1_mlkem768` in strongSwan 6, or check your firewall vendor's post-quantum VPN support."}})
		default:
			s.Findings = append(s.Findings, Finding{ID: "vpn-unknown", Severity: "info",
				Title: g.Host + " answered IKEv2", Detail: g.Note})
		}
		if g.GroupID == 1 || g.GroupID == 2 || g.GroupID == 5 || g.Encryption == "3DES" || g.PRF == "HMAC-SHA1" || g.PRF == "HMAC-MD5" {
			s.Findings = append(s.Findings, Finding{ID: "vpn-weak", Severity: "fail",
				Title:  g.Host + " picked deprecated algorithms",
				Detail: "It chose " + strings.Join(nonEmpty(g.Group, g.Encryption, g.PRF), ", ") + ". These are below current guidance (RFC 8247) even before quantum computers.",
				Fix:    []string{"Allow only AES-GCM or AES-CBC with SHA-2, and groups 19, 20, 21, 31 or MODP-3072+."}})
		}
		if g.GroupID == 19 {
			s.Findings = append(s.Findings, Finding{ID: "vpn-p256", Severity: "info",
				Title: g.Host + " prefers ECP-256 (P-256) key exchange", Detail: "Fine today; P-384 (group 20) or Curve25519 (31) avoid the curve, and an ML-KEM addition matters more."})
		}
	}
	if reached == 0 {
		s.Status = "info"
		if len(d.Gateways) == 0 {
			s.Summary = "No VPN hostnames found."
			s.Findings = append(s.Findings, Finding{ID: "vpn-none", Severity: "info",
				Title:  "No VPN gateway at common names",
				Detail: "We looked for " + strings.Join(vpnLabels, ", ") + " under " + zone + ". Use the command-line tool's --vpn flag to probe a specific gateway."})
		} else {
			s.Summary = "VPN hostnames found, but none answered IKEv2."
			s.Findings = append(s.Findings, Finding{ID: "vpn-silent", Severity: "info",
				Title:  "No IKEv2 answer on UDP port 500",
				Detail: "Many gateways only answer configured peers, use SSL VPN instead of IKEv2, or drop probes. That can't be verified from outside."})
		}
		return s
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{"fail": "Deprecated VPN algorithms.", "warn": "No post-quantum key exchange on the VPN.", "pass": "Post-quantum VPN key exchange.", "info": "VPN answered."}[s.Status]
	return s
}

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}
