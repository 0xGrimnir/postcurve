package check

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SSHDetails is what the SSH section reports.
type SSHDetails struct {
	Banner   string   `json:"banner,omitempty"`
	Software string   `json:"software,omitempty"`
	Kex      []string `json:"kexAlgorithms,omitempty"`
	HostKeys []string `json:"hostKeyAlgorithms,omitempty"`
	Ciphers  []string `json:"ciphers,omitempty"`
	MACs     []string `json:"macs,omitempty"`
}

// Algorithms that are broken or deprecated (RFC 9142, OpenSSH release notes).
var (
	weakSSHKex     = map[string]bool{"diffie-hellman-group1-sha1": true, "diffie-hellman-group14-sha1": true, "diffie-hellman-group-exchange-sha1": true, "rsa1024-sha1": true, "gss-group1-sha1-*": true}
	weakSSHCiphers = map[string]bool{"3des-cbc": true, "arcfour": true, "arcfour128": true, "arcfour256": true, "blowfish-cbc": true, "cast128-cbc": true, "des-cbc": true, "aes128-cbc": true, "aes192-cbc": true, "aes256-cbc": true, "rijndael-cbc@lysator.liu.se": true}
	weakSSHMACs    = map[string]bool{"hmac-md5": true, "hmac-md5-96": true, "hmac-md5-etm@openssh.com": true, "hmac-md5-96-etm@openssh.com": true, "hmac-sha1-96": true, "hmac-sha1-96-etm@openssh.com": true, "umac-64@openssh.com": true, "umac-64-etm@openssh.com": true, "hmac-ripemd160": true}
)

// openSSHVersion pulls "9.6p1" style versions from a banner such as
// "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13". major/minor are 0 if not OpenSSH.
func openSSHVersion(banner string) (major, minor int, text string) {
	i := strings.Index(banner, "OpenSSH_")
	if i < 0 {
		return 0, 0, ""
	}
	v := banner[i+8:]
	if j := strings.IndexAny(v, " \r\n"); j >= 0 {
		v = v[:j]
	}
	fmt.Sscanf(v, "%d.%d", &major, &minor)
	return major, minor, v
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
	if out.Ciphers, err = readList(); err != nil { // client to server
		return nil, err
	}
	if _, err = readList(); err != nil { // server to client
		return nil, err
	}
	if out.MACs, err = readList(); err != nil {
		return nil, err
	}
	if sw := strings.TrimPrefix(out.Banner, "SSH-2.0-"); sw != out.Banner {
		out.Software = sw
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
	pick := func(list []string, weak map[string]bool) []string {
		var out []string
		for _, a := range list {
			if weak[a] {
				out = append(out, a)
			}
		}
		return out
	}
	if w := append(append(pick(d.Kex, weakSSHKex), pick(d.Ciphers, weakSSHCiphers)...), pick(d.MACs, weakSSHMACs)...); len(w) > 0 {
		s.Findings = append(s.Findings, Finding{ID: "ssh-weak", Severity: "warn",
			Title:  "Offers deprecated algorithms: " + strings.Join(w, ", "),
			Detail: "These use SHA-1, MD5, CBC mode or 1024-bit groups. Modern clients won't pick them, but leaving them on allows downgrades by old or misconfigured clients.",
			Fix:    []string{"Remove them from KexAlgorithms, Ciphers and MACs in sshd_config, or upgrade OpenSSH so its defaults apply."}})
	}
	for _, k := range d.Kex {
		if k == "ecdh-sha2-nistp256" {
			s.Findings = append(s.Findings, Finding{ID: "ssh-kex-p256", Severity: "info",
				Title:  "Offers ECDH over P-256 (ecdh-sha2-nistp256)",
				Detail: "Fine for now, and clients that support post-quantum or X25519 key exchange prefer those. In SSH the client's preference order decides which algorithm is used."})
			break
		}
	}
	for _, h := range d.HostKeys {
		if h == "ssh-dss" || h == "ssh-rsa" {
			s.Findings = append(s.Findings, Finding{ID: "ssh-sha1-hostkey", Severity: "info",
				Title:  "Offers " + h + " host-key signatures (SHA-1)",
				Detail: "OpenSSH disabled these by default in 8.8. rsa-sha2-256 and rsa-sha2-512 use the same RSA key without SHA-1."})
			break
		}
	}
	if maj, min, v := openSSHVersion(d.Banner); maj > 0 {
		switch {
		case maj < 9:
			s.Findings = append(s.Findings, Finding{ID: "ssh-version", Severity: "warn",
				Title:  "OpenSSH " + v + " is older than 9.0",
				Detail: "Releases before 9.0 have no post-quantum key exchange and are out of support upstream. Distributions sometimes backport security fixes, so check your vendor's status.",
				Fix:    []string{"Upgrade to a current OpenSSH release from your operating system vendor."}})
		case (maj == 8 && min >= 5) || (maj == 9 && min <= 7):
			s.Findings = append(s.Findings, Finding{ID: "ssh-version", Severity: "info",
				Title:  "OpenSSH " + v + " is in the range affected by CVE-2024-6387 (regreSSHion)",
				Detail: "Versions 8.5p1 to 9.7p1 were affected unless your vendor shipped a patched build. The version string alone can't show backported fixes, so confirm with your distribution."})
		}
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{"fail": "Weak SSH configuration.", "warn": "SSH needs updating.", "pass": "Post-quantum key exchange on.", "info": "Reachable."}[s.Status]
	return s
}
