package check

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// CheckChain judges a pasted certificate chain (PEM, leaf first) without
// connecting anywhere: P-256 CAs, the Windows root rule and the leaf key.
func (ck *Checker) CheckChain(pemText string) (*Result, error) {
	var certs []*x509.Certificate
	rest := []byte(pemText)
	for len(certs) < 12 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("one of the certificates couldn't be read: " + err.Error())
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("paste one or more certificates in PEM format (-----BEGIN CERTIFICATE-----)")
	}
	certs = orderChain(certs)
	leaf := certs[0]
	host := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		host = leaf.DNSNames[0]
	}
	r := &Result{Host: strings.TrimPrefix(host, "*."), CheckedAt: time.Now().UTC(), Findings: []Finding{}}
	for _, c := range certs {
		r.Served = append(r.Served, info(c))
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chains, verr := leaf.Verify(x509.VerifyOptions{Roots: ck.Roots, Intermediates: inter, CurrentTime: time.Now()})
	for _, ch := range chains {
		var p []CertInfo
		for _, c := range ch {
			p = append(p, info(c))
		}
		r.Paths = append(r.Paths, p)
	}
	ck.evaluate(r, leaf, chains, verr, false)
	if r.Verdict == "pass" {
		r.Summary = "This chain is ready for the 2027 cutoffs."
	}
	return r, nil
}

// orderChain puts the leaf first and follows issuers, so a chain pasted in
// any order is read the way a server would send it.
func orderChain(certs []*x509.Certificate) []*x509.Certificate {
	isIssuer := map[string]bool{}
	for _, c := range certs {
		for _, d := range certs {
			if c != d && string(d.RawIssuer) == string(c.RawSubject) {
				isIssuer[string(c.Raw)] = true
			}
		}
	}
	var leaf *x509.Certificate
	for _, c := range certs {
		if !isIssuer[string(c.Raw)] && !c.IsCA {
			leaf = c
			break
		}
	}
	if leaf == nil {
		return certs
	}
	out := []*x509.Certificate{leaf}
	used := map[string]bool{string(leaf.Raw): true}
	for cur := leaf; ; {
		var next *x509.Certificate
		for _, c := range certs {
			if !used[string(c.Raw)] && string(c.RawSubject) == string(cur.RawIssuer) {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		used[string(next.Raw)] = true
		out = append(out, next)
		cur = next
	}
	for _, c := range certs {
		if !used[string(c.Raw)] {
			out = append(out, c)
		}
	}
	return out
}
