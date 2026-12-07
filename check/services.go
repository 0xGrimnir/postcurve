package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// TLSService is one TLS port other than HTTPS on 443.
type TLSService struct {
	Port     string `json:"port"`
	Name     string `json:"service"`
	Open     bool   `json:"open"`
	TLSVer   string `json:"tlsVersion,omitempty"`
	P256CA   string `json:"p256CA,omitempty"`
	WinRoot  string `json:"windowsRoot,omitempty"`
	LeafKey  string `json:"leafKey,omitempty"`
	HybridPQ *bool  `json:"hybridPQ,omitempty"`
	Error    string `json:"error,omitempty"`
}

// ServicesDetails is what the services section reports.
type ServicesDetails struct {
	Host     string       `json:"host"`
	Services []TLSService `json:"services"`
}

var tlsServicePorts = []struct{ port, name, mode string }{
	{"465", "SMTPS", "tls"},
	{"587", "SMTP submission", "smtp"},
	{"636", "LDAPS", "tls"},
	{"993", "IMAPS", "tls"},
	{"995", "POP3S", "tls"},
	{"8443", "HTTPS (alternate)", "tls"},
}

// ServicePorts lets tests point the probe at other ports (port name -> real port).
var ServicePorts = map[string]string{}

func (ck *Checker) serviceTLS(ctx context.Context, ip net.IP, port, mode, host string, cfg *tls.Config) (tls.ConnectionState, error) {
	if mode == "smtp" {
		st, _, err := ck.smtpTLS(ctx, ip, port, host, cfg)
		return st, err
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(ck.Timeout))
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return c.ConnectionState(), nil
}

func (ck *Checker) probeService(ctx context.Context, ip net.IP, host, port, name, mode string) TLSService {
	sv := TLSService{Port: port, Name: name}
	real := port
	if p, ok := ServicePorts[port]; ok {
		real = p
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), real))
	if err != nil {
		return sv
	}
	c.Close()
	sv.Open = true
	st, err := ck.serviceTLS(ctx, ip, real, mode, host, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err != nil {
		sv.Error = "port is open, but no TLS handshake: " + strings.TrimPrefix(friendlyNetErr(err), "TLS handshake failed: ")
		return sv
	}
	sv.TLSVer = tlsVersionName(st.Version)
	var served []CertInfo
	for _, c := range st.PeerCertificates {
		served = append(served, info(c))
	}
	var paths [][]CertInfo
	if len(st.PeerCertificates) > 0 {
		sv.LeafKey = served[0].KeyType
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		chains, _ := st.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: ck.Roots, Intermediates: inter})
		for _, ch := range chains {
			var p []CertInfo
			for _, c := range ch {
				p = append(p, info(c))
			}
			paths = append(paths, p)
		}
	}
	sv.P256CA, _ = ChainP256(served, paths)
	sv.WinRoot, _ = rootP256(paths)
	pq := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if _, err := ck.serviceTLS(ctx, ip, real, mode, host, pq); err == nil {
		t := true
		sv.HybridPQ = &t
	} else if isHandshakeRefusal(err) {
		f := false
		sv.HybridPQ = &f
	}
	return sv
}

// CheckServices looks at TLS on the other ports people commonly expose:
// mail submission and retrieval, LDAPS and alternate HTTPS.
func (ck *Checker) CheckServices(ctx context.Context, host string) Section {
	s := Section{ID: "services", Title: "Other TLS services", Findings: []Finding{}}
	ip, err := ck.Guard.Resolve(ctx, host)
	if err != nil {
		s.Status, s.Summary = "error", err.Error()
		return s
	}
	d := ServicesDetails{Host: host, Services: make([]TLSService, len(tlsServicePorts))}
	var wg sync.WaitGroup
	for i, p := range tlsServicePorts {
		wg.Add(1)
		go func(i int, port, name, mode string) {
			defer wg.Done()
			defer func() {
				if recovered("TLS service probe", recover()) {
					d.Services[i] = TLSService{Port: port, Name: name, Error: "the probe failed unexpectedly"}
				}
			}()
			d.Services[i] = ck.probeService(ctx, ip, host, port, name, mode)
		}(i, p.port, p.name, p.mode)
	}
	wg.Wait()
	sort.SliceStable(d.Services, func(i, j int) bool { return d.Services[i].Open && !d.Services[j].Open })
	s.Details = d
	open := 0
	for _, sv := range d.Services {
		if !sv.Open {
			continue
		}
		open++
		label := fmt.Sprintf("%s (port %s)", sv.Name, sv.Port)
		if sv.TLSVer == "" {
			s.Findings = append(s.Findings, Finding{ID: "svc-notls", Severity: "info", Title: label + " is open", Detail: sv.Error + "."})
			continue
		}
		switch {
		case sv.WinRoot == "affected":
			s.Findings = append(s.Findings, Finding{ID: "svc-winroot", Severity: "fail",
				Title:  label + " chains to a P-256 root",
				Detail: "Windows stops trusting P-256 root certificates on 23 February 2027, so mail and directory clients on Windows will reject this certificate.",
				Fix:    []string{"Replace the certificate on this service with one from a CA whose root and intermediates use P-384 or RSA-3072+."}})
		case sv.P256CA == "affected" || sv.P256CA == "at-risk":
			sev := "warn"
			if sv.Port == "8443" {
				sev = "fail" // browsers visit this one
			}
			s.Findings = append(s.Findings, Finding{ID: "svc-p256", Severity: sev,
				Title:  label + " uses a chain with a P-256 CA",
				Detail: "Chrome and Edge block P-256 CA chains from 15 March 2027 on any port they visit; other clients are likely to follow.",
				Fix:    []string{"Install the same P-384 or RSA-3072+ certificate you use on 443 here too."}})
		}
		switch {
		case sv.HybridPQ != nil && *sv.HybridPQ:
			s.Findings = append(s.Findings, Finding{ID: "svc-pq", Severity: "pass", Title: label + " accepts X25519MLKEM768", Detail: sv.TLSVer + ", " + sv.LeafKey + " key."})
		case sv.HybridPQ != nil:
			sev := "info"
			if sv.Port == "8443" {
				sev = "warn"
			}
			s.Findings = append(s.Findings, Finding{ID: "svc-nopq", Severity: sev, Title: label + " has no post-quantum key exchange",
				Detail: sv.TLSVer + ". Traffic to this service could be recorded now and decrypted later.",
				Fix:    []string{"Upgrade the service's TLS library to one with X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, recent BoringSSL or rustls) and enable it."}})
		}
	}
	if open == 0 {
		s.Status, s.Summary = "info", "No other common TLS ports answered."
		s.Findings = append(s.Findings, Finding{ID: "svc-none", Severity: "info", Title: "Ports 465, 587, 636, 993, 995 and 8443 are closed",
			Detail: "Nothing else to check on " + host + ". Results can differ from other networks, since firewalls may allow only some sources."})
		return s
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = fmt.Sprintf("%d other TLS port(s) open.", open)
	return s
}
