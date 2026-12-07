package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"sort"
	"strings"
	"time"
)

// MXResult describes one mail server.
type MXResult struct {
	Host     string     `json:"host"`
	Pref     uint16     `json:"preference"`
	Reached  bool       `json:"reached"`
	STARTTLS bool       `json:"starttls"`
	TLSVer   string     `json:"tlsVersion,omitempty"`
	HybridPQ *bool      `json:"hybridPQ,omitempty"`
	P256CA   string     `json:"p256CA,omitempty"`
	Served   []CertInfo `json:"servedChain,omitempty"`
	Error    string     `json:"error,omitempty"`
}

// MailDetails is what the mail section reports.
type MailDetails struct {
	Domain  string     `json:"domain"`
	Servers []MXResult `json:"servers"`
}

// CheckMail looks up the domain's MX records and tests STARTTLS on the top two.
func (ck *Checker) CheckMail(ctx context.Context, host, zone string) Section {
	s := Section{ID: "mail", Title: "Mail servers (SMTP)", Findings: []Finding{}}
	domain := host
	mxs, err := ck.lookupMX(ctx, host)
	if (err != nil || len(mxs) == 0) && zone != host {
		domain = zone
		mxs, err = ck.lookupMX(ctx, zone)
	}
	d := MailDetails{Domain: domain}
	if err != nil || len(mxs) == 0 || (len(mxs) == 1 && mxs[0].Host == ".") {
		s.Status, s.Summary, s.Details = "info", "No mail servers published.", d
		s.Findings = append(s.Findings, Finding{ID: "mail-none", Severity: "info",
			Title: "No MX records for " + domain, Detail: "This domain doesn't receive email, so there's nothing to check."})
		return s
	}
	sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	if len(mxs) > 2 {
		mxs = mxs[:2]
	}
	for _, mx := range mxs {
		d.Servers = append(d.Servers, ck.checkMX(ctx, strings.TrimSuffix(mx.Host, "."), mx.Pref))
	}
	s.Details = d

	reached := 0
	for _, m := range d.Servers {
		if !m.Reached {
			continue
		}
		reached++
		switch {
		case !m.STARTTLS:
			s.Findings = append(s.Findings, Finding{ID: "mail-plain", Severity: "fail",
				Title:  m.Host + " doesn't offer STARTTLS",
				Detail: "Mail sent to this server can travel unencrypted.",
				Fix:    []string{"Enable STARTTLS on the mail server, or move mail to a provider that offers it."}})
			continue
		case m.P256CA == "affected" || m.P256CA == "at-risk":
			s.Findings = append(s.Findings, Finding{ID: "mail-p256", Severity: "warn",
				Title:  m.Host + " uses a certificate chain with a P-256 CA",
				Detail: "Chrome's change doesn't apply to mail servers, but the same curve sits in this chain. Worth moving when you next renew.",
				Fix:    []string{"Ask your mail provider, or reissue the mail server's certificate from a CA with a P-384 or RSA-3072+ key."}})
		}
		if m.HybridPQ != nil && !*m.HybridPQ {
			s.Findings = append(s.Findings, Finding{ID: "mail-pq", Severity: "info",
				Title:  m.Host + " doesn't offer post-quantum key exchange",
				Detail: "Mail in transit to this server could be recorded now and decrypted later. Few mail servers support it yet."})
		} else if m.HybridPQ != nil && *m.HybridPQ {
			s.Findings = append(s.Findings, Finding{ID: "mail-pq-ok", Severity: "pass",
				Title: m.Host + " supports hybrid post-quantum key exchange", Detail: "X25519MLKEM768 was accepted over STARTTLS."})
		}
		if m.STARTTLS && m.P256CA == "clear" {
			s.Findings = append(s.Findings, Finding{ID: "mail-chain-ok", Severity: "pass",
				Title: m.Host + " has no P-256 CA in its chain", Detail: "STARTTLS is offered (" + m.TLSVer + ")."})
		}
	}
	if reached == 0 {
		s.Status = "info"
		s.Summary = "Couldn't reach the mail servers on port 25."
		s.Findings = append(s.Findings, Finding{ID: "mail-unreachable", Severity: "info",
			Title:  "Couldn't connect to port 25",
			Detail: "Many hosting networks and home ISPs block outbound port 25. Run the PostCurve command-line tool from a network that allows it to test your mail servers."})
		return s
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{
		"fail": "A mail server accepts unencrypted mail.",
		"warn": "Mail servers work, with P-256 in their chains.",
		"pass": "STARTTLS on, no P-256 CA in the chain.",
		"info": "STARTTLS on.",
	}[s.Status]
	return s
}

func (ck *Checker) checkMX(ctx context.Context, mx string, pref uint16) MXResult {
	r := MXResult{Host: mx, Pref: pref}
	ip, err := ck.Guard.Resolve(ctx, mx)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	base := &tls.Config{ServerName: mx, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	st, starttls, err := ck.smtpTLS(ctx, ip, ck.SMTPPort, mx, base)
	if err != nil && !starttls {
		if errors.Is(err, errNoStartTLS) {
			r.Reached = true
			return r
		}
		r.Error = friendlyNetErr(err)
		return r
	}
	r.Reached, r.STARTTLS = true, true
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.TLSVer = tlsVersionName(st.Version)
	for _, c := range st.PeerCertificates {
		r.Served = append(r.Served, info(c))
	}
	var paths [][]CertInfo
	if len(st.PeerCertificates) > 0 {
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		// Mail certificates often don't match the MX name, so build paths without a name check.
		chains, _ := st.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: ck.Roots, Intermediates: inter})
		for _, ch := range chains {
			var p []CertInfo
			for _, c := range ch {
				p = append(p, info(c))
			}
			paths = append(paths, p)
		}
	}
	r.P256CA, _ = ChainP256(r.Served, paths)

	pq := &tls.Config{ServerName: mx, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if _, _, err := ck.smtpTLS(ctx, ip, ck.SMTPPort, mx, pq); err == nil {
		t := true
		r.HybridPQ = &t
	} else if isHandshakeRefusal(err) {
		f := false
		r.HybridPQ = &f
	}
	return r
}

var errNoStartTLS = errors.New("server does not offer STARTTLS")

// smtpTLS connects, says EHLO and upgrades with STARTTLS. starttls reports
// whether the server advertised it.
func (ck *Checker) smtpTLS(ctx context.Context, ip net.IP, port, mx string, cfg *tls.Config) (tls.ConnectionState, bool, error) {
	d := net.Dialer{Timeout: ck.Timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return tls.ConnectionState{}, false, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * ck.Timeout))
	c, err := smtp.NewClient(conn, mx)
	if err != nil {
		conn.Close()
		return tls.ConnectionState{}, false, fmt.Errorf("smtp greeting: %w", err)
	}
	defer c.Close()
	if err := c.Hello("postcurve.dev"); err != nil {
		return tls.ConnectionState{}, false, err
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return tls.ConnectionState{}, false, errNoStartTLS
	}
	if err := c.StartTLS(cfg); err != nil {
		return tls.ConnectionState{}, true, err
	}
	st, _ := c.TLSConnectionState()
	_ = c.Quit()
	return st, true, nil
}
