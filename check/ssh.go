package check

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// SSHDetails is what the SSH section reports.
type SSHDetails struct {
	Banner   string   `json:"banner,omitempty"`
	Kex      []string `json:"kexAlgorithms,omitempty"`
	HostKeys []string `json:"hostKeyAlgorithms,omitempty"`
}

var pqKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

// ReadSSHOffer connects to an SSH server and reads its key-exchange offer
// (the KEXINIT message). It never authenticates.
func ReadSSHOffer(ctx context.Context, addr string, timeout time.Duration) (*SSHDetails, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(c)
	out := &SSHDetails{}
	for i := 0; i < 20; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			out.Banner = strings.TrimSpace(line)
			break
		}
	}
	if out.Banner == "" {
		return nil, errors.New("no SSH banner")
	}
	if _, err := io.WriteString(c, "SSH-2.0-PostCurve_1.0\r\n"); err != nil {
		return nil, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	if plen < 20 || plen > 64<<10 {
		return nil, errors.New("unexpected packet size")
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	payload := body[:len(body)-int(hdr[4])]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT
		return nil, errors.New("no KEXINIT")
	}
	p := payload[17:]
	readList := func() ([]string, error) {
		if len(p) < 4 {
			return nil, errors.New("short KEXINIT")
		}
		n := binary.BigEndian.Uint32(p)
		if int(n) > len(p)-4 {
			return nil, errors.New("bad name-list")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		if s == "" {
			return nil, nil
		}
		return strings.Split(s, ","), nil
	}
	if out.Kex, err = readList(); err != nil {
		return nil, err
	}
	if out.HostKeys, err = readList(); err != nil {
		return nil, err
	}
	// Drop the client-side marker pseudo-algorithms servers append.
	var kex []string
	for _, k := range out.Kex {
		if !strings.HasPrefix(k, "ext-info-") && !strings.HasPrefix(k, "kex-strict-") {
			kex = append(kex, k)
		}
	}
	out.Kex = kex
	return out, nil
}

// CheckSSH reports whether the host's SSH server offers post-quantum key
// exchange and which host-key types it uses.
func (ck *Checker) CheckSSH(ctx context.Context, host string) Section {
	s := Section{ID: "ssh", Title: "SSH", Findings: []Finding{}}
	ip, err := ck.Guard.Resolve(ctx, host)
	if err != nil {
		s.Status, s.Summary = "error", err.Error()
		return s
	}
	d, err := ReadSSHOffer(ctx, net.JoinHostPort(ip.String(), ck.SSHPort), ck.Timeout)
	if err != nil {
		s.Status, s.Summary = "info", "No SSH server answered on port "+ck.SSHPort+"."
		s.Findings = append(s.Findings, Finding{ID: "ssh-none", Severity: "info",
			Title: "No SSH server reachable", Detail: "Nothing to check — which is usually what you want for a public website."})
		return s
	}
	s.Details = d
	hasPQ := ""
	for _, k := range d.Kex {
		for _, p := range pqKex {
			if k == p && hasPQ == "" {
				hasPQ = k
			}
		}
	}
	if hasPQ != "" {
		s.Findings = append(s.Findings, Finding{ID: "ssh-pq", Severity: "pass",
			Title: "Offers post-quantum key exchange (" + hasPQ + ")", Detail: "SSH sessions are protected against record-now, decrypt-later attacks."})
	} else {
		s.Findings = append(s.Findings, Finding{ID: "ssh-nopq", Severity: "warn",
			Title:  "No post-quantum key exchange offered",
			Detail: "Recorded SSH sessions could be decrypted later.",
			Fix:    []string{"Upgrade to OpenSSH 9.0 or later (10.0+ uses mlkem768x25519-sha256 by default) and remove any KexAlgorithms override that drops it."}})
	}
	for _, h := range d.HostKeys {
		if h == "ecdsa-sha2-nistp256" {
			s.Findings = append(s.Findings, Finding{ID: "ssh-p256", Severity: "info",
				Title:  "Offers an ECDSA P-256 host key",
				Detail: "Clients may verify this server with a P-256 signature. Ed25519 or RSA host keys avoid that curve.",
				Fix:    []string{"Prefer an Ed25519 host key (HostKey /etc/ssh/ssh_host_ed25519_key) and drop the ECDSA one once clients have learned the new key."}})
			break
		}
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{"warn": "No post-quantum key exchange.", "pass": "Post-quantum key exchange on.", "info": "Reachable."}[s.Status]
	return s
}
