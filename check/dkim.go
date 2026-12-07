package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Common DKIM selectors. DKIM keys can only be found by name, so this is a
// best-effort list of the selectors popular mail services and tools use.
var dkimSelectors = []string{
	"default", "dkim", "mail", "email", "smtp", "selector1", "selector2", "google", "k1", "k2", "k3",
	"s1", "s2", "key1", "key2", "sig1", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3",
	"zoho", "zmail", "mxvault", "mandrill", "mailjet", "pm", "pm-bounces", "everlytickey1", "everlytickey2",
	"hs1", "hs2", "krs", "scph0316", "cm", "dk", "mx", "200608", "20161025", "20210112", "20230601",
}

// DKIMKey is one published DKIM key.
type DKIMKey struct {
	Selector string `json:"selector"`
	KeyType  string `json:"keyType"`
	Bits     int    `json:"bits,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

// DKIMDetails is what the DKIM section reports.
type DKIMDetails struct {
	Domain  string    `json:"domain"`
	Checked int       `json:"selectorsChecked"`
	Keys    []DKIMKey `json:"keys,omitempty"`
}

func txtJoin(data []byte) string {
	var b strings.Builder
	for len(data) > 0 {
		l := int(data[0])
		if 1+l > len(data) {
			break
		}
		b.Write(data[1 : 1+l])
		data = data[1+l:]
	}
	return b.String()
}

func parseDKIM(sel, txt string) (DKIMKey, bool) {
	tags := map[string]string{}
	for _, part := range strings.Split(txt, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			tags[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.Join(strings.Fields(kv[1]), "")
		}
	}
	p, ok := tags["p"]
	if !ok || (tags["v"] != "" && tags["v"] != "DKIM1") {
		return DKIMKey{}, false
	}
	k := DKIMKey{Selector: sel, KeyType: "RSA"}
	if strings.EqualFold(tags["k"], "ed25519") {
		k.KeyType = "Ed25519"
	}
	if p == "" {
		k.Revoked = true
		return k, true
	}
	raw, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return k, true
	}
	if k.KeyType == "Ed25519" {
		k.Bits = 256
		return k, true
	}
	if pub, err := x509.ParsePKIXPublicKey(raw); err == nil {
		switch pk := pub.(type) {
		case *rsa.PublicKey:
			k.Bits = pk.N.BitLen()
		case *ecdsa.PublicKey:
			k.KeyType, k.Bits = "ECDSA "+pk.Curve.Params().Name, pk.Curve.Params().BitSize
		case ed25519.PublicKey:
			k.KeyType, k.Bits = "Ed25519", 256
		}
	} else if pk, err := x509.ParsePKCS1PublicKey(raw); err == nil {
		k.Bits = pk.N.BitLen()
	}
	return k, true
}

// CheckDKIM looks for DKIM keys at common selectors and judges their strength.
func (ck *Checker) CheckDKIM(ctx context.Context, domain string) Section {
	s := Section{ID: "dkim", Title: "Email signing keys (DKIM)", Findings: []Finding{}}
	d := DKIMDetails{Domain: domain, Checked: len(dkimSelectors)}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4) // keep the DNS burst per check small
	for _, sel := range dkimSelectors {
		wg.Add(1)
		go func(sel string) {
			defer wg.Done()
			defer func() { recovered("DKIM lookup", recover()) }()
			sem <- struct{}{}
			defer func() { <-sem }()
			recs, _, err := queryDNS(ctx, ck.DNS, sel+"._domainkey."+domain, typeTXT)
			if err != nil {
				return
			}
			for _, r := range recs {
				if k, ok := parseDKIM(sel, txtJoin(r.Data)); ok {
					mu.Lock()
					d.Keys = append(d.Keys, k)
					mu.Unlock()
					return
				}
			}
		}(sel)
	}
	wg.Wait()
	sort.Slice(d.Keys, func(i, j int) bool { return d.Keys[i].Selector < d.Keys[j].Selector })
	s.Details = d
	if len(d.Keys) == 0 {
		s.Status, s.Summary = "info", "No DKIM keys at common selectors."
		s.Findings = append(s.Findings, Finding{ID: "dkim-none", Severity: "info",
			Title:  fmt.Sprintf("No DKIM keys found at %d common selectors", len(dkimSelectors)),
			Detail: "DKIM keys can only be found by name. Your mail service may use a selector we didn't try; the selector is in the DKIM-Signature header (s=) of a message you've sent."})
		return s
	}
	var weak, short, ok []string
	for _, k := range d.Keys {
		switch {
		case k.Revoked:
		case k.KeyType == "RSA" && k.Bits > 0 && k.Bits < 1024:
			weak = append(weak, fmt.Sprintf("%s (RSA-%d)", k.Selector, k.Bits))
		case k.KeyType == "RSA" && k.Bits > 0 && k.Bits < 2048:
			short = append(short, fmt.Sprintf("%s (RSA-%d)", k.Selector, k.Bits))
		default:
			desc := k.KeyType
			if k.Bits > 0 && k.KeyType == "RSA" {
				desc = fmt.Sprintf("RSA-%d", k.Bits)
			}
			ok = append(ok, k.Selector+" ("+desc+")")
		}
	}
	if len(weak) > 0 {
		s.Findings = append(s.Findings, Finding{ID: "dkim-weak", Severity: "fail",
			Title:  "DKIM keys shorter than 1024 bits: " + strings.Join(weak, ", "),
			Detail: "Keys this short can be factored today, letting anyone sign mail as your domain. Receivers ignore them.",
			Fix:    []string{"Generate a 2048-bit RSA DKIM key in your mail service, publish it under a new selector, switch signing to it, then remove the old record."}})
	}
	if len(short) > 0 {
		s.Findings = append(s.Findings, Finding{ID: "dkim-1024", Severity: "warn",
			Title:  "1024-bit DKIM keys: " + strings.Join(short, ", "),
			Detail: "1024-bit RSA is below current guidance (RFC 8301 recommends 2048). Large providers already rotate to 2048-bit keys.",
			Fix:    []string{"Rotate to a 2048-bit RSA key under a new selector, then retire the old one."}})
	}
	if len(ok) > 0 {
		s.Findings = append(s.Findings, Finding{ID: "dkim-ok", Severity: "pass",
			Title:  "DKIM keys: " + strings.Join(ok, ", "),
			Detail: "Strong enough today. No post-quantum DKIM algorithm is standardized yet, so there's nothing further to do for now."})
	}
	s.Status = sectionStatus(s.Findings)
	s.Summary = map[string]string{"fail": "A DKIM key is too short to trust.", "warn": "1024-bit DKIM keys in use.", "pass": "DKIM keys are 2048-bit or Ed25519.", "info": "Only revoked DKIM keys found."}[s.Status]
	return s
}
