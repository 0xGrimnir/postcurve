package check

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// safeClient is an HTTPS client whose every connection goes through the
// Guard, so redirects or discovery documents can't point it at private networks.
func (ck *Checker) safeClient() *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if port != ck.Port {
				return nil, errors.New("only port " + ck.Port + " is allowed")
			}
			ip, err := ck.Guard.Resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{Timeout: ck.Timeout}
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		},
		TLSClientConfig:       &tls.Config{RootCAs: ck.Roots, MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: ck.Timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       10 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   2 * ck.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" {
				return errors.New("redirect not followed")
			}
			return nil
		},
	}
}

func (ck *Checker) getJSON(ctx context.Context, u string, v any) error {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" {
		return errors.New("not an https URL")
	}
	if p := pu.Port(); p == "" && ck.Port != "443" {
		pu.Host = net.JoinHostPort(pu.Hostname(), ck.Port)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", pu.String(), nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "PostCurve/1.0 (+https://postcurve.dev)")
	resp, err := ck.safeClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(v)
}

// JWK is the subset of a JSON Web Key we look at.
type JWK struct {
	Kid string `json:"kid,omitempty"`
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	N   string `json:"n,omitempty"`
}

// SigningDetails is what the signing-keys section reports.
type SigningDetails struct {
	Issuer  string   `json:"issuer,omitempty"`
	JWKSURI string   `json:"jwksUri,omitempty"`
	Keys    []string `json:"keys,omitempty"`
	Algs    []string `json:"signingAlgs,omitempty"`
}

// CheckSigningKeys reads the host's OpenID Connect discovery document and
// its published signing keys (JWKS), looking for P-256 (ES256) keys.
func (ck *Checker) CheckSigningKeys(ctx context.Context, host string) Section {
	s := Section{ID: "signing", Title: "Login signing keys (OpenID Connect)", Findings: []Finding{}}
	var disc struct {
		Issuer  string   `json:"issuer"`
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
	}
	d := SigningDetails{}
	if err := ck.getJSON(ctx, "https://"+host+"/.well-known/openid-configuration", &disc); err != nil || disc.JWKSURI == "" {
		s.Status, s.Summary, s.Details = "info", "No OpenID Connect provider here.", d
		s.Findings = append(s.Findings, Finding{ID: "oidc-none", Severity: "info",
			Title:  "No OpenID Connect discovery document on " + host,
			Detail: "Only sites that issue logins (identity providers, SSO, APIs) publish signing keys. Nothing to check."})
		return s
	}
	d.Issuer, d.JWKSURI, d.Algs = disc.Issuer, disc.JWKSURI, disc.Algs
	var set struct {
		Keys []JWK `json:"keys"`
	}
	if err := ck.getJSON(ctx, disc.JWKSURI, &set); err != nil {
		s.Status, s.Summary, s.Details = "error", "Couldn't fetch the published signing keys.", d
		return s
	}
	p256, weakRSA := 0, 0
	for _, k := range set.Keys {
		desc := k.Kty
		switch {
		case k.Kty == "EC":
			desc = "EC " + k.Crv
			if k.Crv == "P-256" || k.Alg == "ES256" {
				p256++
			}
		case k.Kty == "RSA":
			if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil {
				bits := len(b) * 8
				desc = fmt.Sprintf("RSA %d", bits)
				if bits < 2048 {
					weakRSA++
				}
			}
		case k.Kty == "OKP":
			desc = "OKP " + k.Crv
		}
		if k.Alg != "" {
			desc += " (" + k.Alg + ")"
		}
		if k.Use != "" && k.Use != "sig" {
			desc += " [" + k.Use + "]"
		}
		d.Keys = append(d.Keys, desc)
	}
	s.Details = d
	if weakRSA > 0 {
		s.Findings = append(s.Findings, Finding{ID: "jwks-weakrsa", Severity: "fail",
			Title:  fmt.Sprintf("%d signing key(s) use RSA shorter than 2048 bits", weakRSA),
			Detail: "Tokens signed with these keys can be forged with feasible effort today.",
			Fix:    []string{"Rotate to RSA-3072 or ECDSA P-384 (ES384) keys in your identity provider."}})
	}
	if p256 > 0 {
		s.Findings = append(s.Findings, Finding{ID: "jwks-p256", Severity: "warn",
			Title:  fmt.Sprintf("%d login signing key(s) use ECDSA P-256 (ES256)", p256),
			Detail: "ES256 is the most common way to sign login tokens, and it's the same curve. If P-256 is weakened, an attacker could forge logins to anything that trusts this issuer.",
			Fix: []string{
				"Check whether your identity provider can issue ES384 (P-384) or RS256 with 3072-bit keys, and which algorithms your apps accept.",
				"Plan key rotation now: apps cache keys, so a change takes time to roll out safely.",
			}})
	}
	if p256 == 0 && weakRSA == 0 {
		s.Findings = append(s.Findings, Finding{ID: "jwks-ok", Severity: "pass",
			Title: "No P-256 signing keys published", Detail: fmt.Sprintf("%d key(s) checked.", len(set.Keys))})
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{"fail": "Weak signing keys published.", "warn": "Login tokens are signed with P-256.", "pass": "No P-256 signing keys."}[s.Status]
	return s
}
