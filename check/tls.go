package check

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"time"
)

// CertInfo is a plain description of one certificate.
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	IssuerOrg  string    `json:"issuerOrg,omitempty"`
	KeyType    string    `json:"keyType"`
	IsP256     bool      `json:"isP256"`
	IsCA       bool      `json:"isCA"`
	SelfSigned bool      `json:"selfSigned"`
	NotAfter   time.Time `json:"notAfter"`
	SigAlg     string    `json:"sigAlg"`
	SHA256     string    `json:"sha256"`
}

// Finding is one result line shown to the user.
type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"` // fail | warn | pass | info
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Fix      []string `json:"fix,omitempty"`
}

// Result is the full answer for one host.
type Result struct {
	Host      string       `json:"host"`
	IP        string       `json:"ip,omitempty"`
	CheckedAt time.Time    `json:"checkedAt"`
	Verdict   string       `json:"verdict"` // fail | warn | pass | error
	Summary   string       `json:"summary"`
	Error     string       `json:"error,omitempty"`
	TLSVer    string       `json:"tlsVersion,omitempty"`
	HybridPQ  *bool        `json:"hybridPQ,omitempty"`
	P256CA    string       `json:"p256CA,omitempty"` // affected | at-risk | clear | unknown
	Served    []CertInfo   `json:"servedChain,omitempty"`
	Paths     [][]CertInfo `json:"trustPaths,omitempty"`
	Server    string       `json:"server,omitempty"`
	CDN       string       `json:"cdn,omitempty"`
	Findings  []Finding    `json:"findings"`
}

func describeKey(c *x509.Certificate) (string, bool) {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "ECDSA P-256", true
		case elliptic.P384():
			return "ECDSA P-384", false
		case elliptic.P521():
			return "ECDSA P-521", false
		}
		return "ECDSA " + k.Curve.Params().Name, false
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen()), false
	case ed25519.PublicKey:
		return "Ed25519", false
	}
	// Post-quantum or unknown key types (e.g. ML-DSA) land here.
	return c.PublicKeyAlgorithm.String(), false
}

func rsaBits(c *x509.Certificate) int {
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok {
		return k.N.BitLen()
	}
	return 0
}

func info(c *x509.Certificate) CertInfo {
	kt, p256 := describeKey(c)
	sum := sha256.Sum256(c.Raw)
	org := ""
	if len(c.Issuer.Organization) > 0 {
		org = c.Issuer.Organization[0]
	}
	return CertInfo{
		Subject:    nameOf(c.Subject.CommonName, c.Subject.Organization),
		Issuer:     nameOf(c.Issuer.CommonName, c.Issuer.Organization),
		IssuerOrg:  org,
		KeyType:    kt,
		IsP256:     p256,
		IsCA:       c.IsCA,
		SelfSigned: string(c.RawIssuer) == string(c.RawSubject),
		NotAfter:   c.NotAfter.UTC(),
		SigAlg:     c.SignatureAlgorithm.String(),
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

func nameOf(cn string, org []string) string {
	if cn != "" {
		return cn
	}
	if len(org) > 0 {
		return org[0]
	}
	return "(unnamed)"
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// Checker holds settings shared by every check.
type Checker struct {
	Roots    *x509.CertPool
	Port     string // HTTPS port (443)
	SMTPPort string // 25
	SSHPort  string // 22
	Timeout  time.Duration
	Guard    *Guard
	DNS      string // resolver address for DNSKEY/DS queries

	// Optional overrides (tests).
	LookupMX func(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS func(ctx context.Context, name string) ([]*net.NS, error)
}

func (ck *Checker) dial(ctx context.Context, ip net.IP, host string, cfg *tls.Config) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: ck.Timeout}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), ck.Port))
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(ck.Timeout))
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// Progress receives named steps while a check runs, so callers can show live
// progress: "resolve", "handshake", "chain", "pq" (and section IDs for domain checks).
type Progress func(step, detail string)

// Check runs the handful of handshakes a browser visit would make.
func (ck *Checker) Check(ctx context.Context, host string) *Result {
	return ck.CheckProgress(ctx, host, nil)
}

// CheckProgress is Check with live progress reports.
func (ck *Checker) CheckProgress(ctx context.Context, host string, progress Progress) *Result {
	step := func(name, detail string) {
		if progress != nil {
			progress(name, detail)
		}
	}
	r := &Result{Host: host, CheckedAt: time.Now().UTC(), Findings: []Finding{}}

	ip, err := ck.Guard.Resolve(ctx, host)
	if err != nil {
		r.Verdict, r.Error = "error", err.Error()
		r.Summary = "We couldn't check this host."
		return r
	}
	r.IP = ip.String()
	step("resolve", r.IP)

	// 1. Ordinary handshake (Go's defaults offer hybrid ML-KEM first, like Chrome).
	base := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we verify ourselves below so we can still report untrusted chains
		MinVersion:         tls.VersionTLS10,
	}
	conn, err := ck.dial(ctx, ip, host, base)
	if err != nil {
		r.Verdict = "error"
		r.Error = friendlyNetErr(err)
		r.Summary = "We couldn't complete a TLS handshake with this host on port " + ck.Port + "."
		return r
	}
	st := conn.ConnectionState()
	r.TLSVer = tlsVersionName(st.Version)
	step("handshake", r.TLSVer)
	r.Server, r.CDN = probeHTTP(conn, host)
	conn.Close()

	for _, c := range st.PeerCertificates {
		r.Served = append(r.Served, info(c))
	}
	if len(st.PeerCertificates) == 0 {
		r.Verdict, r.Error, r.Summary = "error", "server sent no certificate", "The server sent no certificate."
		return r
	}
	leaf := st.PeerCertificates[0]

	// 2. Build trust paths the way a browser would.
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	chains, verr := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         ck.Roots,
		Intermediates: inter,
		CurrentTime:   time.Now(),
	})
	for _, ch := range chains {
		var p []CertInfo
		for _, c := range ch {
			p = append(p, info(c))
		}
		r.Paths = append(r.Paths, p)
	}

	step("chain", fmt.Sprintf("%d certificates", len(st.PeerCertificates)))

	// 3. Hybrid post-quantum key exchange: offer ONLY X25519MLKEM768.
	pq := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
	}
	if c2, err := ck.dial(ctx, ip, host, pq); err == nil {
		t := true
		r.HybridPQ = &t
		c2.Close()
	} else if isHandshakeRefusal(err) {
		f := false
		r.HybridPQ = &f
	}

	switch {
	case r.HybridPQ == nil:
		step("pq", "unknown")
	case *r.HybridPQ:
		step("pq", "supported")
	default:
		step("pq", "not supported")
	}
	ck.evaluate(r, leaf, chains, verr)
	return r
}

func isHandshakeRefusal(err error) bool {
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "handshake failure") ||
		strings.Contains(s, "protocol version") ||
		strings.Contains(s, "unsupported") ||
		strings.Contains(s, "EOF") ||
		strings.Contains(s, "connection reset")
}

func friendlyNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "Connection refused on port 443 — is HTTPS enabled for this host?"
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "deadline exceeded"):
		return "Timed out connecting to the host."
	case strings.Contains(s, "protocol version"):
		return "The server only offers TLS versions too old to negotiate."
	}
	return "TLS handshake failed: " + s
}

// probeHTTP sends one HEAD request on the already-open connection to read
// the Server header — used only to tailor the fix instructions.
func probeHTTP(c *tls.Conn, host string) (server, cdn string) {
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprintf(c, "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: PostCurve/1.0 (+https://postcurve.dev)\r\nConnection: close\r\n\r\n", host)
	tp := textproto.NewReader(bufio.NewReaderSize(c, 16<<10))
	if _, err := tp.ReadLine(); err != nil {
		return "", ""
	}
	h, _ := tp.ReadMIMEHeader()
	server = h.Get("Server")
	sl := strings.ToLower(server)
	switch {
	case h.Get("Cf-Ray") != "" || sl == "cloudflare":
		cdn = "Cloudflare"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(sl, "cloudfront"):
		cdn = "Amazon CloudFront"
	case h.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(h.Get("Via")), "varnish"):
		cdn = "Fastly"
	case strings.Contains(sl, "akamai"):
		cdn = "Akamai"
	case h.Get("X-Vercel-Id") != "":
		cdn = "Vercel"
	case strings.Contains(sl, "netlify"):
		cdn = "Netlify"
	case h.Get("X-Azure-Ref") != "":
		cdn = "Azure Front Door"
	}
	if len(server) > 80 {
		server = server[:80]
	}
	return server, cdn
}

func hasP256CA(path []CertInfo) bool {
	for i, c := range path {
		if i == 0 {
			continue
		}
		if c.IsP256 {
			return true
		}
	}
	return false
}

func (ck *Checker) evaluate(r *Result, leaf *x509.Certificate, chains [][]*x509.Certificate, verr error) {
	add := func(f Finding) { r.Findings = append(r.Findings, f) }

	// --- Trust ---
	if verr != nil {
		add(Finding{ID: "trust", Severity: "fail", Title: "Certificate isn't trusted",
			Detail: "Browsers would already warn on this site: " + verr.Error() + ".",
			Fix:    []string{"Install a certificate from a publicly trusted CA, and serve the full chain (leaf + intermediates)."}})
	}
	if time.Until(leaf.NotAfter) < 0 {
		add(Finding{ID: "expiry", Severity: "fail", Title: "Certificate has expired",
			Detail: "Expired " + leaf.NotAfter.UTC().Format("2 Jan 2006") + "."})
	} else if d := time.Until(leaf.NotAfter); d < 14*24*time.Hour {
		add(Finding{ID: "expiry", Severity: "warn", Title: "Certificate expires soon",
			Detail: fmt.Sprintf("Expires %s (%d days).", leaf.NotAfter.UTC().Format("2 Jan 2006"), int(d.Hours()/24))})
	}

	// --- P-256 CA (Chrome, 15 March 2027) ---
	servedHit := hasP256CA(r.Served)
	allPaths, anyPath := len(r.Paths) > 0, false
	for _, p := range r.Paths {
		if hasP256CA(p) {
			anyPath = true
		} else {
			allPaths = false
		}
	}
	var hits []string
	seen := map[string]bool{}
	collect := func(list []CertInfo) {
		for i, c := range list {
			if i > 0 && c.IsP256 && !seen[c.SHA256] {
				seen[c.SHA256] = true
				hits = append(hits, c.Subject)
			}
		}
	}
	collect(r.Served)
	for _, p := range r.Paths {
		collect(p)
	}
	caFix := ck.caFix(r)
	switch {
	case servedHit || (len(r.Paths) > 0 && allPaths):
		r.P256CA = "affected"
		add(Finding{ID: "p256ca", Severity: "fail",
			Title:  "Chains to a P-256 CA — Chrome will block this site from 15 March 2027",
			Detail: "These CA certificates use an ECDSA P-256 key: " + strings.Join(hits, ", ") + ". After 15 March 2027 Chrome intends to show a full-page warning for certificates that chain to a P-256 CA.",
			Fix:    caFix})
	case anyPath:
		r.P256CA = "at-risk"
		add(Finding{ID: "p256ca", Severity: "warn",
			Title:  "One possible trust path goes through a P-256 CA",
			Detail: "The chain you serve is clean, but an alternative path a browser may build includes " + strings.Join(hits, ", ") + ". Confirm with your CA which chain to serve.",
			Fix:    caFix})
	case len(r.Paths) == 0:
		r.P256CA = "unknown"
		add(Finding{ID: "p256ca", Severity: "info",
			Title:  "Couldn't build a trusted path, so the P-256 CA check is incomplete",
			Detail: "Fix the trust problem first, then recheck."})
	default:
		r.P256CA = "clear"
		add(Finding{ID: "p256ca", Severity: "pass",
			Title:  "No P-256 CA in your chain",
			Detail: "Every CA certificate in the served chain and trust path uses a key Chrome will keep trusting after 15 March 2027."})
	}

	// --- Leaf key ---
	kt, p256 := describeKey(leaf)
	bits := rsaBits(leaf)
	switch {
	case p256:
		add(Finding{ID: "leafkey", Severity: "warn", Title: "Your own certificate key is ECDSA P-256",
			Detail: "Not covered by the 15 March cutoff, but Google strongly encourages moving server keys off P-256. P-384 or RSA-3072 are the interim choices NSA recommends.",
			Fix:    leafFix(r)})
	case bits > 0 && bits < 2048:
		add(Finding{ID: "leafkey", Severity: "fail", Title: "Your certificate key is " + kt, Detail: "Too short to be trusted. Reissue with RSA-3072 or ECDSA P-384.", Fix: leafFix(r)})
	case bits >= 2048 && bits < 3072:
		add(Finding{ID: "leafkey", Severity: "info", Title: "Your certificate key is " + kt,
			Detail: "Fine today. NSA's interim baseline is RSA-3072 or P-384 — consider it at your next renewal.", Fix: leafFix(r)})
	default:
		add(Finding{ID: "leafkey", Severity: "pass", Title: "Your certificate key is " + kt, Detail: "Meets the interim baseline (P-384 or RSA-3072+)."})
	}

	// --- Hybrid PQ key exchange ---
	switch {
	case r.HybridPQ == nil:
		add(Finding{ID: "pqkex", Severity: "info", Title: "Couldn't determine post-quantum key exchange support",
			Detail: "The test handshake failed for a reason other than a refusal. Try again later."})
	case *r.HybridPQ:
		add(Finding{ID: "pqkex", Severity: "pass", Title: "Hybrid post-quantum key exchange (X25519MLKEM768) is on",
			Detail: "Traffic to visitors on current browsers is protected against record-now, decrypt-later attacks."})
	default:
		d := "Visitors' traffic can be recorded today and decrypted later. Current Chrome, Edge, Firefox and Safari all offer X25519MLKEM768 — your server just needs to accept it."
		if r.TLSVer != "TLS 1.3" {
			d = "Your server negotiated " + r.TLSVer + ", which can't do post-quantum key exchange. " + d
		}
		add(Finding{ID: "pqkex", Severity: "warn", Title: "No hybrid post-quantum key exchange", Detail: d, Fix: pqFix(r)})
	}

	// --- Overall ---
	r.Verdict = "pass"
	for _, f := range r.Findings {
		if f.Severity == "fail" {
			r.Verdict = "fail"
			break
		}
		if f.Severity == "warn" {
			r.Verdict = "warn"
		}
	}
	switch {
	case r.P256CA == "affected":
		r.Summary = "Action required before 15 March 2027."
	case r.Verdict == "fail":
		r.Summary = "This site has a problem to fix now."
	case r.Verdict == "warn":
		r.Summary = "Ready for 15 March — with upgrades worth making."
	default:
		r.Summary = "Ready. Nothing to change."
	}
}

func (ck *Checker) caFix(r *Result) []string {
	issuerOrg := ""
	if len(r.Served) > 0 {
		issuerOrg = r.Served[0].IssuerOrg
	}
	fix := []string{}
	switch r.CDN {
	case "Cloudflare":
		fix = append(fix,
			"Your certificate is served by Cloudflare. In the Cloudflare dashboard open SSL/TLS → Edge Certificates and check which certificate authority issues your edge certificate; switch to one without a P-256 CA key, or follow Cloudflare's own guidance on the 15 March change.")
	case "":
	default:
		fix = append(fix, "Your certificate appears to be served by "+r.CDN+". Ask them (or check their dashboard) how to get an edge certificate from a CA without a P-256 key before 15 March 2027.")
	}
	if strings.Contains(issuerOrg, "Let's Encrypt") {
		fix = append(fix, "Let's Encrypt's current ECDSA chain uses P-384 keys. Renew so your server picks up the current chain, and serve the full chain file (fullchain.pem).")
	}
	fix = append(fix,
		"Get a replacement certificate from a CA whose key is P-384 or RSA-3072+ (Chrome suggests a CNSA 1.0-compliant CA), install it with its full chain, then recheck here.",
		"Update your ACME client or provider settings too, so automatic renewals don't bring the old chain back.")
	return fix
}

func leafFix(r *Result) []string {
	if r.CDN == "Cloudflare" {
		return []string{"Cloudflare manages your edge key. Check SSL/TLS → Edge Certificates for the key types available on your plan."}
	}
	return []string{
		"certbot: `certbot renew --cert-name <name> --key-type ecdsa --elliptic-curve secp384r1 --force-renewal`",
		"acme.sh: `acme.sh --issue -d <domain> --keylength ec-384 --force`, then reinstall the certificate",
		"Caddy: add `key_type p384` to the global options block",
		"Commercial CA: generate a new P-384 or RSA-3072 key and CSR, and reissue.",
	}
}

func pqFix(r *Result) []string {
	s := strings.ToLower(r.Server)
	nginx := "nginx (needs OpenSSL 3.5+; check with `nginx -V`): set `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;` and make sure `ssl_protocols` includes TLSv1.3"
	apache := "Apache httpd (needs OpenSSL 3.5+): add `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1` and enable TLSv1.3 in `SSLProtocol`"
	haproxy := "HAProxy (needs OpenSSL 3.5+): add `ssl-default-bind-curves X25519MLKEM768:X25519:P-384` to the global section"
	caddy := "Caddy: recent releases enable X25519MLKEM768 by default — upgrade Caddy and remove any custom `curves` setting"
	switch {
	case r.CDN == "Cloudflare":
		return []string{"Cloudflare offers hybrid post-quantum key exchange to browsers on its edge by default — if this check says it's off, look for a custom cipher or TLS setting on this hostname, and make sure it's proxied (orange cloud)."}
	case r.CDN != "":
		return []string{"Your site is served through " + r.CDN + ". Check their documentation for post-quantum (X25519MLKEM768) key exchange and turn it on for this hostname."}
	case strings.Contains(s, "nginx"):
		return []string{nginx}
	case strings.Contains(s, "apache"):
		return []string{apache}
	case strings.Contains(s, "caddy"):
		return []string{caddy}
	case strings.Contains(s, "microsoft-iis"):
		return []string{"IIS / Windows Server: post-quantum TLS depends on your Windows Server version — check Microsoft's current guidance, or terminate TLS on a proxy or CDN that supports X25519MLKEM768."}
	}
	return []string{nginx, apache, haproxy, caddy, "Behind a load balancer or CDN? Turn it on there — that's where TLS terminates."}
}
