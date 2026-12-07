package check

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

var dnssecAlgs = map[byte]string{
	5: "RSA/SHA-1", 7: "RSA/SHA-1 (NSEC3)", 8: "RSA/SHA-256", 10: "RSA/SHA-512",
	13: "ECDSA P-256/SHA-256", 14: "ECDSA P-384/SHA-384", 15: "Ed25519", 16: "Ed448",
}

func algName(a byte) string {
	if n, ok := dnssecAlgs[a]; ok {
		return fmt.Sprintf("%s (algorithm %d)", n, a)
	}
	return fmt.Sprintf("algorithm %d", a)
}

// DNSSECDetails is what the DNSSEC section reports.
type DNSSECDetails struct {
	Zone       string   `json:"zone"`
	Signed     bool     `json:"signed"`
	KeyAlgs    []string `json:"keyAlgorithms,omitempty"`
	DSAlgs     []string `json:"dsAlgorithms,omitempty"`
	HasP256Key bool     `json:"hasP256Key"`
	Keys       []string `json:"keys,omitempty"` // e.g. "KSK RSA/SHA-256 2048-bit"
}

// dnskeyRSABits reads the modulus size from an RSA DNSKEY (RFC 3110).
func dnskeyRSABits(pub []byte) int {
	if len(pub) < 3 {
		return 0
	}
	el, off := int(pub[0]), 1
	if el == 0 {
		el, off = int(pub[1])<<8|int(pub[2]), 3
	}
	if off > len(pub) || el >= len(pub)-off {
		return 0 // exponent runs past the key: malformed
	}
	mod := pub[off+el:]
	return new(big.Int).SetBytes(mod).BitLen()
}

// CheckDNSSEC reads the zone's DNSKEY and DS records.
func (ck *Checker) CheckDNSSEC(ctx context.Context, zone string) Section {
	s := Section{ID: "dnssec", Title: "DNSSEC", Findings: []Finding{}}
	d := DNSSECDetails{Zone: zone}
	keys, rcode, err := queryDNS(ctx, ck.DNS, zone, typeDNSKEY)
	if err != nil {
		s.Status, s.Summary = "error", "We couldn't query DNS for this zone."
		s.Details = d
		return s
	}
	if rcode != 0 && rcode != 3 {
		s.Status, s.Summary = "error", fmt.Sprintf("The resolver returned an error (rcode %d).", rcode)
		s.Details = d
		return s
	}
	algs := map[byte]bool{}
	var shortRSA []string
	for _, k := range keys {
		if len(k.Data) >= 4 {
			a := k.Data[3]
			algs[a] = true
			role := "ZSK"
			if k.Data[1]&1 == 1 {
				role = "KSK"
			}
			desc := role + " " + strings.SplitN(algName(a), " (", 2)[0]
			if a == 5 || a == 7 || a == 8 || a == 10 {
				if bits := dnskeyRSABits(k.Data[4:]); bits > 0 {
					desc += fmt.Sprintf(" %d-bit", bits)
					if bits < 2048 {
						shortRSA = append(shortRSA, fmt.Sprintf("%s %d-bit", role, bits))
					}
				}
			}
			d.Keys = append(d.Keys, desc)
		}
	}
	sort.Strings(d.Keys)
	ds, _, _ := queryDNS(ctx, ck.DNS, zone, typeDS)
	dsAlgs := map[byte]bool{}
	for _, r := range ds {
		if len(r.Data) >= 4 {
			dsAlgs[r.Data[2]] = true
		}
	}
	d.Signed = len(algs) > 0
	for _, a := range sortedAlgs(algs) {
		d.KeyAlgs = append(d.KeyAlgs, algName(a))
	}
	for _, a := range sortedAlgs(dsAlgs) {
		d.DSAlgs = append(d.DSAlgs, algName(a))
	}
	s.Details = d

	if !d.Signed {
		s.Findings = append(s.Findings, Finding{ID: "dnssec-off", Severity: "info",
			Title:  "DNSSEC isn't enabled for " + zone,
			Detail: "There are no DNSSEC keys to assess. This isn't affected by the P-256 change."})
		s.Status, s.Summary = "info", "Not signed."
		return s
	}
	if len(dsAlgs) == 0 {
		s.Findings = append(s.Findings, Finding{ID: "dnssec-nods", Severity: "warn",
			Title:  "Signed, but the parent zone has no DS record",
			Detail: "Resolvers can't validate these signatures until a DS record is published at your registrar.",
			Fix:    []string{"Publish the DS record your DNS provider gives you at your domain registrar."}})
	}
	switch {
	case algs[5] || algs[7]:
		s.Findings = append(s.Findings, Finding{ID: "dnssec-sha1", Severity: "fail",
			Title:  "Signed with RSA/SHA-1",
			Detail: "SHA-1 DNSSEC algorithms are deprecated and some validators already reject them.",
			Fix:    []string{"Ask your DNS provider for an algorithm rollover to ECDSA P-384 (14), RSA/SHA-256 (8) or Ed25519 (15)."}})
	}
	if len(shortRSA) > 0 {
		s.Findings = append(s.Findings, Finding{ID: "dnssec-rsa1024", Severity: "warn",
			Title:  "RSA keys shorter than 2048 bits: " + strings.Join(shortRSA, ", "),
			Detail: "1024-bit RSA zone-signing keys were common for years but are now below every current recommendation.",
			Fix:    []string{"Ask your DNS provider to roll the zone-signing key to 2048-bit RSA, or to an algorithm rollover to ECDSA P-384 (14) or Ed25519 (15)."}})
	}
	if algs[13] {
		d.HasP256Key = true
		s.Details = d
		s.Findings = append(s.Findings, Finding{ID: "dnssec-p256", Severity: "warn",
			Title:  "Zone is signed with ECDSA P-256 (algorithm 13)",
			Detail: "Chrome's 15 March change doesn't touch DNSSEC, but this is the same curve. If P-256 is weakened, forged DNS answers for your domain become the next risk. Post-quantum DNSSEC algorithms aren't standardized yet, so this is something to plan for, not an emergency.",
			Fix: []string{
				"Ask your DNS provider whether it supports an algorithm rollover to ECDSA P-384 (algorithm 14) and what its post-quantum plans are.",
				"Algorithm rollovers must be done in steps with your registrar's DS record — follow your provider's procedure rather than switching in one go.",
			}})
	}
	if !algs[13] && !algs[5] && !algs[7] {
		s.Findings = append(s.Findings, Finding{ID: "dnssec-ok", Severity: "pass",
			Title:  "Zone is signed with " + strings.Join(d.KeyAlgs, ", "),
			Detail: "No P-256 or SHA-1 keys."})
	}
	s.Status = sectionStatus(s.Findings)
	switch s.Status {
	case "fail":
		s.Summary = "Uses a deprecated algorithm."
	case "warn":
		s.Summary = "Signed with a key type worth planning to replace."
	default:
		s.Summary = "Signed, no P-256 keys."
	}
	return s
}

func sortedAlgs(m map[byte]bool) []byte {
	var out []byte
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
