package check

import (
	"context"
	"crypto/x509"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// New returns a Checker with production defaults.
func New(roots *x509.CertPool, guard *Guard) *Checker {
	return &Checker{
		Roots:    roots,
		Port:     "443",
		SMTPPort: "25",
		SSHPort:  "22",
		Timeout:  8 * time.Second,
		Guard:    guard,
		DNS:      DNSServer(),
	}
}

func (ck *Checker) lookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if ck.LookupMX != nil {
		return ck.LookupMX(ctx, name)
	}
	return net.DefaultResolver.LookupMX(ctx, name)
}

func (ck *Checker) lookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	if ck.LookupNS != nil {
		return ck.LookupNS(ctx, name)
	}
	return net.DefaultResolver.LookupNS(ctx, name)
}

// ZoneApex walks up from host to the first name with NS records (the DNS zone
// that holds it), without needing a public-suffix list.
func (ck *Checker) ZoneApex(ctx context.Context, host string) string {
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		if ns, err := ck.lookupNS(ctx, name); err == nil && len(ns) > 0 {
			return name
		}
	}
	return host
}

// Section is one part of a whole-domain report.
type Section struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Status   string    `json:"status"` // pass | warn | fail | info | error | skipped
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings"`
	Details  any       `json:"details,omitempty"`
}

// DomainReport covers the public cryptography around a domain beyond its website.
type DomainReport struct {
	Host      string    `json:"host"`
	Zone      string    `json:"zone"`
	CheckedAt time.Time `json:"checkedAt"`
	Sections  []Section `json:"sections"`
}

// DomainOptions turns optional checks on.
type DomainOptions struct {
	SSH      bool // connect to port 22 and read the key-exchange offer
	Services bool // TLS on 465, 587, 636, 993, 995 and 8443
	VPN      bool // IKEv2 on UDP 500 at common VPN hostnames
}

// AllDomainChecks turns every optional check on.
var AllDomainChecks = DomainOptions{SSH: true, Services: true, VPN: true}

// CheckDomain runs the DNSSEC, mail and signing-key checks (and SSH if asked) in parallel.
func (ck *Checker) CheckDomain(ctx context.Context, host string, opt DomainOptions) *DomainReport {
	return ck.CheckDomainProgress(ctx, host, opt, nil)
}

// CheckDomainProgress is CheckDomain, reporting each section as it finishes.
func (ck *Checker) CheckDomainProgress(ctx context.Context, host string, opt DomainOptions, progress Progress) *DomainReport {
	var pmu sync.Mutex
	rep := &DomainReport{Host: host, CheckedAt: time.Now().UTC()}
	rep.Zone = ck.ZoneApex(ctx, host)
	type job struct {
		id, title string
		fn        func() Section
	}
	jobs := []job{
		{"dnssec", "DNSSEC", func() Section { return ck.CheckDNSSEC(ctx, rep.Zone) }},
		{"caa", "Certificate authority rules (CAA)", func() Section { return ck.CheckCAA(ctx, host, rep.Zone) }},
		{"mail", "Mail servers (SMTP)", func() Section { return ck.CheckMail(ctx, host, rep.Zone) }},
		{"dkim", "Email signing keys (DKIM)", func() Section { return ck.CheckDKIM(ctx, rep.Zone) }},
		{"signing", "Login signing keys (OpenID Connect)", func() Section { return ck.CheckSigningKeys(ctx, host) }},
	}
	if opt.SSH {
		jobs = append(jobs, job{"ssh", "SSH", func() Section { return ck.CheckSSH(ctx, host) }})
	}
	if opt.Services {
		jobs = append(jobs, job{"services", "Other TLS services", func() Section { return ck.CheckServices(ctx, host) }})
	}
	if opt.VPN {
		jobs = append(jobs, job{"vpn", "VPN gateways (IKEv2)", func() Section { return ck.CheckVPN(ctx, rep.Zone) }})
	}
	rep.Sections = make([]Section, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			var sec Section
			if err := safely(j.id+" check", func() { sec = j.fn() }); err != nil {
				sec = failedSection(j.id, j.title)
			}
			rep.Sections[i] = sec
			if progress != nil {
				pmu.Lock()
				progress(sec.ID, sec.Status)
				pmu.Unlock()
			}
		}(i, j)
	}
	wg.Wait()
	return rep
}

// sectionStatus is the worst severity among findings.
func sectionStatus(fs []Finding) string {
	rank := map[string]int{"fail": 4, "warn": 3, "pass": 2, "info": 1}
	best, status := 0, "info"
	for _, f := range fs {
		if rank[f.Severity] > best {
			best, status = rank[f.Severity], f.Severity
		}
	}
	return status
}

// ChainP256 reports whether any CA certificate in the served chain or a
// verified path uses an ECDSA P-256 key: affected | at-risk | clear | unknown.
func ChainP256(served []CertInfo, paths [][]CertInfo) (string, []CertInfo) {
	var hits []CertInfo
	seen := map[string]bool{}
	collect := func(list []CertInfo) {
		for i, c := range list {
			if i > 0 && c.IsP256 && !seen[c.SHA256] {
				seen[c.SHA256] = true
				hits = append(hits, c)
			}
		}
	}
	collect(served)
	for _, p := range paths {
		collect(p)
	}
	all, any := len(paths) > 0, false
	for _, p := range paths {
		if hasP256CA(p) {
			any = true
		} else {
			all = false
		}
	}
	switch {
	case hasP256CA(served) || (len(paths) > 0 && all):
		return "affected", hits
	case any:
		return "at-risk", hits
	case len(paths) == 0:
		return "unknown", hits
	}
	return "clear", hits
}

// Summary is the compact, one-row view of an HTTPS check, used for bulk checks.
type Summary struct {
	Host      string   `json:"host"`
	Rank      int      `json:"rank,omitempty"`
	Verdict   string   `json:"verdict"`
	P256CA    string   `json:"p256CA,omitempty"`
	P256CAs   []string `json:"p256CAs,omitempty"`     // subjects of P-256 CA certificates
	P256Orgs  []string `json:"p256CAOrgs,omitempty"`  // their organizations
	WinRoot   string   `json:"windowsRoot,omitempty"` // affected | at-risk | clear | unknown
	HybridPQ  *bool    `json:"hybridPQ,omitempty"`
	DefaultPQ *bool    `json:"defaultPQ,omitempty"`
	Group     string   `json:"defaultGroup,omitempty"`
	LeafKey   string   `json:"leafKey,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	IssuerOrg string   `json:"issuerOrg,omitempty"`
	CDN       string   `json:"cdn,omitempty"`
	TLS       string   `json:"tls,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Summarize flattens a Result.
func Summarize(r *Result) Summary {
	s := Summary{Host: r.Host, Verdict: r.Verdict, P256CA: r.P256CA, HybridPQ: r.HybridPQ,
		DefaultPQ: r.DefaultPQ, Group: r.DefaultGroup, CDN: r.CDN, TLS: r.TLSVer, Error: r.Error}
	if r.Verdict != "error" {
		s.WinRoot, _ = rootP256(r.Paths)
	}
	if len(r.Served) > 0 {
		s.LeafKey = r.Served[0].KeyType
		s.Issuer = r.Served[0].Issuer
		s.IssuerOrg = r.Served[0].IssuerOrg
	}
	_, hits := ChainP256(r.Served, r.Paths)
	orgs := map[string]bool{}
	for _, h := range hits {
		s.P256CAs = append(s.P256CAs, h.Subject)
		o := subjectOrg(h, r)
		if o != "" && !orgs[o] {
			orgs[o] = true
			s.P256Orgs = append(s.P256Orgs, o)
		}
	}
	sort.Strings(s.P256Orgs)
	return s
}

// subjectOrg finds the organization that operates a CA certificate: the
// IssuerOrg of the certificate below it in a chain.
func subjectOrg(ca CertInfo, r *Result) string {
	lists := append([][]CertInfo{r.Served}, r.Paths...)
	for _, l := range lists {
		for i := 1; i < len(l); i++ {
			if l[i].SHA256 == ca.SHA256 {
				return l[i-1].IssuerOrg
			}
		}
	}
	return ""
}
