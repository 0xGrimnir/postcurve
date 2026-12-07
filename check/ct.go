package check

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// CTSource is the Certificate Transparency search endpoint (crt.sh's JSON
// output). Overridable for tests and self-hosted mirrors.
var CTSource = "https://crt.sh/"

// Discovery lists hostnames found in Certificate Transparency logs.
type Discovery struct {
	Domain    string     `json:"domain"`
	Names     []string   `json:"names"`
	Total     int        `json:"total"`
	Truncated bool       `json:"truncated"`
	Issuers   []CTIssuer `json:"issuers,omitempty"`
}

// CTIssuer is one CA that has issued unexpired certificates for the domain.
type CTIssuer struct {
	Name    string `json:"name"`
	CAID    int64  `json:"caId"`
	Certs   int    `json:"certificates"`
	KeyType string `json:"keyType,omitempty"`
	IsP256  bool   `json:"isP256"`
	sample  int64
}

// Discover finds every hostname under domain that has appeared on a publicly
// logged certificate. Wildcards are reported without the "*." prefix.
func Discover(ctx context.Context, domain string, limit int) (*Discovery, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	u := CTSource + "?q=" + url.QueryEscape("%."+domain) + "&output=json&exclude=expired"
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "PostCurve/1.0 (+https://postcurve.dev)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, errors.New("the Certificate Transparency search didn't answer in time — try again in a minute")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the Certificate Transparency search returned HTTP %d — try again in a minute", resp.StatusCode)
	}
	var rows []struct {
		NameValue  string `json:"name_value"`
		IssuerName string `json:"issuer_name"`
		IssuerCA   int64  `json:"issuer_ca_id"`
		ID         int64  `json:"id"`
		Serial     string `json:"serial_number"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&rows); err != nil {
		return nil, errors.New("couldn't read the Certificate Transparency results")
	}
	seen := map[string]bool{}
	issuers := map[int64]*CTIssuer{}
	serials := map[string]bool{}
	for _, r := range rows {
		if r.IssuerCA != 0 && !serials[fmt.Sprint(r.IssuerCA, r.Serial)] {
			serials[fmt.Sprint(r.IssuerCA, r.Serial)] = true
			is := issuers[r.IssuerCA]
			if is == nil {
				is = &CTIssuer{Name: issuerLabel(r.IssuerName), CAID: r.IssuerCA, sample: r.ID}
				issuers[r.IssuerCA] = is
			}
			is.Certs++
		}
		for _, n := range strings.Split(r.NameValue, "\n") {
			n = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
			if n == "" || strings.ContainsAny(n, " @*") {
				continue
			}
			if n == domain || strings.HasSuffix(n, "."+domain) {
				seen[n] = true
			}
		}
	}
	d := &Discovery{Domain: domain}
	for n := range seen {
		d.Names = append(d.Names, n)
	}
	sort.Slice(d.Names, func(i, j int) bool {
		a, b := d.Names[i], d.Names[j]
		if strings.Count(a, ".") != strings.Count(b, ".") {
			return strings.Count(a, ".") < strings.Count(b, ".")
		}
		return a < b
	})
	for _, is := range issuers {
		d.Issuers = append(d.Issuers, *is)
	}
	sort.Slice(d.Issuers, func(i, j int) bool { return d.Issuers[i].Certs > d.Issuers[j].Certs })
	d.Total = len(d.Names)
	if limit > 0 && len(d.Names) > limit {
		d.Names, d.Truncated = d.Names[:limit], true
	}
	return d, nil
}

// issuerLabel turns "C=US, O=Let's Encrypt, CN=E7" into "Let's Encrypt E7".
func issuerLabel(dn string) string {
	var o, cn string
	for _, part := range strings.Split(dn, ", ") {
		if v, ok := strings.CutPrefix(part, "O="); ok {
			o = strings.Trim(v, `"`)
		}
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			cn = strings.Trim(v, `"`)
		}
	}
	switch {
	case cn == "":
		return o
	case o == "" || strings.Contains(cn, o):
		return cn
	}
	return o + " " + cn
}

var (
	issuerKeyMu    sync.Mutex
	issuerKeyCache = map[int64]CTIssuer{}
)

// IssuerKeys looks up the key type of the top issuers' CA certificates: it
// fetches one certificate each issued from the CT search, then the issuing CA
// certificate from the URL in that certificate (Authority Information Access).
func (ck *Checker) IssuerKeys(ctx context.Context, d *Discovery, limit int) {
	var wg sync.WaitGroup
	for i := range d.Issuers {
		if i >= limit {
			break
		}
		is := &d.Issuers[i]
		issuerKeyMu.Lock()
		c, ok := issuerKeyCache[is.CAID]
		issuerKeyMu.Unlock()
		if ok {
			is.KeyType, is.IsP256 = c.KeyType, c.IsP256
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { recovered("issuer key lookup", recover()) }()
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			ca, err := ck.issuerCert(ctx, is.sample)
			if err != nil {
				return
			}
			is.KeyType, is.IsP256 = describeKey(ca)
			issuerKeyMu.Lock()
			issuerKeyCache[is.CAID] = *is
			issuerKeyMu.Unlock()
		}()
	}
	wg.Wait()
}

func (ck *Checker) issuerCert(ctx context.Context, certID int64) (*x509.Certificate, error) {
	body, err := fetch(ctx, http.DefaultClient, fmt.Sprintf("%s?d=%d", CTSource, certID), 64<<10)
	if err != nil {
		return nil, err
	}
	leaf, err := parseCertBytes(body)
	if err != nil {
		return nil, err
	}
	for _, u := range leaf.IssuingCertificateURL {
		b, err := fetch(ctx, ck.aiaClient(), u, 64<<10)
		if err != nil {
			continue
		}
		if c, err := parseCertBytes(b); err == nil {
			return c, nil
		}
	}
	return nil, errors.New("no issuer certificate")
}

func parseCertBytes(b []byte) (*x509.Certificate, error) {
	if p, _ := pem.Decode(b); p != nil {
		b = p.Bytes
	}
	if c, err := x509.ParseCertificate(b); err == nil {
		return c, nil
	}
	return nil, errors.New("not a certificate")
}

func fetch(ctx context.Context, c *http.Client, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PostCurve/1.0 (+https://postcurve.dev)")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// aiaClient fetches CA certificates from the URLs certificates name. CA
// certificate URLs are usually plain HTTP on port 80, so it allows 80 and 443,
// and every connection still goes through the Guard.
func (ck *Checker) aiaClient() *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if port != "80" && port != "443" && !ck.Guard.AllowPrivate {
				return nil, errors.New("only ports 80 and 443 are allowed")
			}
			ip, err := ck.Guard.Resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{Timeout: 8 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		},
		ResponseHeaderTimeout: 8 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return errors.New("too many redirects")
			}
			return nil
		}}
}
