package check

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A Cryptographic Bill of Materials (CBOM) in CycloneDX 1.6 JSON: every
// algorithm, certificate, key and protocol a check observed.

type cbomAlgo struct {
	primitive, curve, param string
	quantumLevel, classical int
	funcs                   []string
	oid                     string
}

// What PostCurve knows about the algorithms it reports.
var cbomAlgos = map[string]cbomAlgo{
	"X25519MLKEM768":     {"kem", "", "768", 3, 128, []string{"keygen", "encapsulate", "decapsulate"}, ""},
	"SecP256r1MLKEM768":  {"kem", "", "768", 3, 128, []string{"keygen", "encapsulate", "decapsulate"}, ""},
	"SecP384r1MLKEM1024": {"kem", "", "1024", 5, 192, []string{"keygen", "encapsulate", "decapsulate"}, ""},
	"ML-KEM-768":         {"kem", "", "768", 3, 0, []string{"keygen", "encapsulate", "decapsulate"}, "2.16.840.1.101.3.4.4.2"},
	"X25519":             {"key-agree", "Curve25519", "", 0, 128, []string{"keygen", "keyderive"}, "1.3.101.110"},
	"P-256 (secp256r1)":  {"key-agree", "secp256r1", "", 0, 128, []string{"keygen", "keyderive"}, "1.2.840.10045.3.1.7"},
	"P-384 (secp384r1)":  {"key-agree", "secp384r1", "", 0, 192, []string{"keygen", "keyderive"}, "1.3.132.0.34"},
	"P-521 (secp521r1)":  {"key-agree", "secp521r1", "", 0, 256, []string{"keygen", "keyderive"}, "1.3.132.0.35"},
	"ECDSA P-256":        {"signature", "secp256r1", "", 0, 128, []string{"sign", "verify"}, "1.2.840.10045.3.1.7"},
	"ECDSA P-384":        {"signature", "secp384r1", "", 0, 192, []string{"sign", "verify"}, "1.3.132.0.34"},
	"ECDSA P-521":        {"signature", "secp521r1", "", 0, 256, []string{"sign", "verify"}, "1.3.132.0.35"},
	"Ed25519":            {"signature", "Curve25519", "", 0, 128, []string{"sign", "verify"}, "1.3.101.112"},
}

type cbomBuilder struct {
	comps []map[string]any
	refs  map[string]string
	n     int
}

func (b *cbomBuilder) ref(prefix string) string {
	b.n++
	return fmt.Sprintf("%s-%d", prefix, b.n)
}

// algorithm adds (once) an algorithm component and returns its bom-ref.
func (b *cbomBuilder) algorithm(name string) string {
	if r, ok := b.refs["alg:"+name]; ok {
		return r
	}
	ref := b.ref("alg")
	b.refs["alg:"+name] = ref
	props := map[string]any{"executionEnvironment": "unknown", "implementationPlatform": "unknown"}
	a, known := cbomAlgos[name]
	switch {
	case known:
	case strings.HasPrefix(name, "RSA"):
		a = cbomAlgo{primitive: "signature", funcs: []string{"sign", "verify"}, oid: "1.2.840.113549.1.1.1"}
		var bits int
		fmt.Sscanf(strings.TrimPrefix(name, "RSA "), "%d", &bits)
		if bits > 0 {
			a.param = fmt.Sprint(bits)
			a.classical = map[bool]int{true: 112, false: 128}[bits < 3072]
		}
	case strings.Contains(name, "ML-KEM"):
		a = cbomAlgo{primitive: "kem", quantumLevel: 3}
	case strings.Contains(name, "ML-DSA") || strings.Contains(name, "SLH-DSA"):
		a = cbomAlgo{primitive: "signature", quantumLevel: 3}
	default:
		a = cbomAlgo{primitive: "unknown"}
	}
	props["primitive"] = a.primitive
	if a.curve != "" {
		props["curve"] = a.curve
	}
	if a.param != "" {
		props["parameterSetIdentifier"] = a.param
	}
	if a.classical > 0 {
		props["classicalSecurityLevel"] = a.classical
	}
	props["nistQuantumSecurityLevel"] = a.quantumLevel
	if len(a.funcs) > 0 {
		props["cryptoFunctions"] = a.funcs
	}
	cp := map[string]any{"assetType": "algorithm", "algorithmProperties": props}
	if a.oid != "" {
		cp["oid"] = a.oid
	}
	b.comps = append(b.comps, map[string]any{"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp})
	return ref
}

func (b *cbomBuilder) certificate(c CertInfo, where string) string {
	if r, ok := b.refs["cert:"+c.SHA256]; ok {
		return r
	}
	ref := b.ref("cert")
	b.refs["cert:"+c.SHA256] = ref
	keyAlg := b.algorithm(c.KeyType)
	keyRef := b.ref("key")
	b.comps = append(b.comps, map[string]any{
		"type": "cryptographic-asset", "bom-ref": keyRef, "name": "Public key: " + c.Subject,
		"cryptoProperties": map[string]any{"assetType": "related-crypto-material",
			"relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": keyAlg, "format": "X.509 SubjectPublicKeyInfo"}},
	})
	b.comps = append(b.comps, map[string]any{
		"type": "cryptographic-asset", "bom-ref": ref, "name": c.Subject,
		"description": where,
		"cryptoProperties": map[string]any{"assetType": "certificate", "certificateProperties": map[string]any{
			"subjectName": c.Subject, "issuerName": c.Issuer, "notValidAfter": c.NotAfter.Format(time.RFC3339),
			"signatureAlgorithmRef": b.algorithm(sigAlgName(c.SigAlg)), "subjectPublicKeyRef": keyRef,
			"certificateFormat": "X.509", "certificateExtension": "crt",
		}},
		"properties": []map[string]string{{"name": "postcurve:sha256", "value": c.SHA256}, {"name": "postcurve:isCA", "value": fmt.Sprint(c.IsCA)}},
	})
	return ref
}

func sigAlgName(s string) string {
	switch {
	case strings.HasPrefix(s, "ECDSA-SHA256"):
		return "ECDSA P-256"
	case strings.HasPrefix(s, "ECDSA-SHA384"):
		return "ECDSA P-384"
	case strings.HasPrefix(s, "ECDSA-SHA512"):
		return "ECDSA P-521"
	case strings.Contains(s, "RSA"):
		return "RSA"
	}
	return s
}

func (b *cbomBuilder) protocol(name, typ, version string, algs []string, host string) {
	var refs []string
	for _, a := range algs {
		refs = append(refs, b.algorithm(a))
	}
	pp := map[string]any{"type": typ}
	if version != "" {
		pp["version"] = version
	}
	if len(refs) > 0 {
		pp["cryptoRefArray"] = refs
	}
	b.comps = append(b.comps, map[string]any{"type": "cryptographic-asset", "bom-ref": b.ref("proto"), "name": name,
		"cryptoProperties": map[string]any{"assetType": "protocol", "protocolProperties": pp},
		"properties":       []map[string]string{{"name": "postcurve:host", "value": host}}})
}

// BuildCBOM turns HTTPS results and optional domain reports into a CycloneDX 1.6 document.
func BuildCBOM(results []*Result, domains []*DomainReport, toolVersion string) map[string]any {
	b := &cbomBuilder{refs: map[string]string{}}
	for _, r := range results {
		if r == nil || r.Verdict == "error" {
			continue
		}
		groups := r.Groups
		if len(groups) == 0 && r.HybridPQ != nil && *r.HybridPQ {
			groups = []string{"X25519MLKEM768"}
		}
		ver := strings.TrimPrefix(r.TLSVer, "TLS ")
		b.protocol("TLS "+r.Host+":443", "tls", ver, groups, r.Host)
		if r.HTTP3 != nil && r.HTTP3.Group != "" {
			b.protocol("QUIC (HTTP/3) "+r.Host+":443", "other", "1", []string{r.HTTP3.Group}, r.Host)
		}
		for _, c := range r.Served {
			b.certificate(c, "Served by "+r.Host)
		}
		for _, p := range r.Paths {
			for _, c := range p {
				b.certificate(c, "Trust path for "+r.Host)
			}
		}
	}
	for _, d := range domains {
		if d == nil {
			continue
		}
		for _, s := range d.Sections {
			switch det := s.Details.(type) {
			case DNSSECDetails:
				var algs []string
				for _, k := range det.KeyAlgs {
					algs = append(algs, strings.SplitN(k, " (", 2)[0])
				}
				if len(algs) > 0 {
					b.protocol("DNSSEC "+det.Zone, "other", "", algs, det.Zone)
				}
			case *SSHDetails:
				b.protocol("SSH "+d.Host+":22", "ssh", "2.0", append(append([]string{}, det.Kex...), det.HostKeys...), d.Host)
			case DKIMDetails:
				for _, k := range det.Keys {
					name := k.KeyType
					if k.KeyType == "RSA" && k.Bits > 0 {
						name = fmt.Sprintf("RSA %d", k.Bits)
					}
					b.algorithm(name)
				}
			case MailDetails:
				for _, m := range det.Servers {
					for _, c := range m.Served {
						b.certificate(c, "Mail server "+m.Host)
					}
				}
			case VPNDetails:
				for _, g := range det.Gateways {
					if g.Group != "" {
						b.protocol("IKEv2 "+g.Host, "ipsec", "2", nonEmpty(g.Group, g.AddKE, g.Encryption, g.PRF), g.Host)
					}
				}
			}
		}
	}
	sort.SliceStable(b.comps, func(i, j int) bool {
		return b.comps[i]["cryptoProperties"].(map[string]any)["assetType"].(string) < b.comps[j]["cryptoProperties"].(map[string]any)["assetType"].(string)
	})
	u := make([]byte, 16)
	rand.Read(u)
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	return map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:]),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]any{{"type": "application", "name": "PostCurve", "version": toolVersion, "externalReferences": []map[string]string{{"type": "website", "url": "https://postcurve.dev"}}}}},
		},
		"components": b.comps,
	}
}
