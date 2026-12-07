package check

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Local scanning: source code, configuration, dependency manifests, keys,
// certificates and binaries, looking for P-256 and missing post-quantum
// key exchange. Nothing leaves the machine.

// ScanHit is one thing the scan found.
type ScanHit struct {
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Kind     string `json:"kind"` // code | config | dependency | key | certificate | binary
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Match    string `json:"match,omitempty"`
	Algo     string `json:"algorithm,omitempty"`
}

// ScanReport is the result of scanning a directory or file.
type ScanReport struct {
	Root    string         `json:"root"`
	Files   int            `json:"filesScanned"`
	Hits    []ScanHit      `json:"hits"`
	Counts  map[string]int `json:"counts"`
	Skipped int            `json:"skipped,omitempty"`
}

type lineRule struct {
	id, sev, title, algo string
	re                   *regexp.Regexp
	unless               *regexp.Regexp // skip the line if this also matches
}

var pqRe = regexp.MustCompile(`(?i)mlkem|ml-kem|kyber|sntrup761`)

var lineRules = []lineRule{
	{"p256-curve", "warn", "P-256 curve", "ECDSA P-256", regexp.MustCompile(`(?i)\b(secp256r1|prime256v1|nistp256|NID_X9_62_prime256v1)\b`), nil},
	{"p256-go", "warn", "P-256 curve (Go)", "ECDSA P-256", regexp.MustCompile(`\b(elliptic|ecdh)\.P256\(\)|\btls\.CurveP256\b`), nil},
	{"p256-dotnet", "warn", "P-256 curve (.NET)", "ECDSA P-256", regexp.MustCompile(`ECCurve\.NamedCurves\.nistP256|ECDsaCng\(256\)`), nil},
	{"p256-jwk", "warn", "P-256 key (JWK / WebCrypto)", "ECDSA P-256", regexp.MustCompile(`(?i)["']?(namedCurve|crv)["']?\s*[:=]\s*["']P-256["']`), nil},
	{"es256", "warn", "ES256 signatures (ECDSA P-256)", "ECDSA P-256", regexp.MustCompile(`["'\s:=(]ES256["'\s,)]`), nil},
	{"tls-groups", "warn", "TLS group list without post-quantum key exchange", "", regexp.MustCompile(`(?i)\b(ssl_ecdh_curve|ecdhCurve|SSLOpenSSLConfCmd\s+(Curves|Groups)|ssl-default-bind-curves|ssl-default-server-curves|CurvePreferences|-groups|Groups\s*=)\b`), pqRe},
	{"ssh-kex", "warn", "SSH KexAlgorithms without post-quantum key exchange", "", regexp.MustCompile(`(?i)^\s*KexAlgorithms\s+[^+^-]`), pqRe},
	{"rsa-small", "fail", "RSA key generated below 2048 bits", "RSA", regexp.MustCompile(`(?i)(rsa\.GenerateKey\([^,]+,\s*(512|1024)\s*\)|key_size\s*=\s*(512|1024)\b|modulusLength\s*:\s*(512|1024)\b|genrsa\s+(-\S+\s+)*(512|1024)\b|-newkey\s+rsa:(512|1024)\b)`), nil},
	{"rsa-2048", "info", "RSA-2048 key generation (interim guidance is 3072+)", "RSA", regexp.MustCompile(`(?i)(rsa\.GenerateKey\([^,]+,\s*2048\s*\)|key_size\s*=\s*2048\b|modulusLength\s*:\s*2048\b|genrsa\s+(-\S+\s+)*2048\b|-newkey\s+rsa:2048\b)`), nil},
	{"pq", "pass", "Post-quantum algorithm in use", "", regexp.MustCompile(`(?i)\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|ML-KEM-(512|768|1024)|ML-DSA-(44|65|87)|SLH-DSA|sntrup761x25519)`), nil},
}

var textExt = map[string]string{
	".go": "code", ".py": "code", ".js": "code", ".mjs": "code", ".cjs": "code", ".ts": "code", ".tsx": "code", ".jsx": "code",
	".java": "code", ".kt": "code", ".scala": "code", ".cs": "code", ".c": "code", ".cc": "code", ".cpp": "code", ".h": "code",
	".hpp": "code", ".rs": "code", ".rb": "code", ".php": "code", ".swift": "code", ".m": "code", ".mm": "code", ".sh": "code",
	".ps1": "code", ".lua": "code", ".ex": "code", ".exs": "code", ".dart": "code",
	".yaml": "config", ".yml": "config", ".json": "config", ".toml": "config", ".ini": "config", ".conf": "config", ".cfg": "config",
	".tf": "config", ".hcl": "config", ".xml": "config", ".properties": "config", ".cnf": "config",
}

var textNames = map[string]string{"Dockerfile": "config", "Caddyfile": "config", "sshd_config": "config", "ssh_config": "config", "haproxy.cfg": "config", "nginx.conf": "config", "httpd.conf": "config", "openssl.cnf": "config"}

var keyExt = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".key": true, ".pub": true, ".der": true}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true, ".terraform": true, ".idea": true, ".vscode": true}

// ScanPath walks root and reports what it finds.
func ScanPath(root string) (*ScanReport, error) {
	rep := &ScanReport{Root: root, Hits: []ScanHit{}, Counts: map[string]int{}}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	visit := func(path string, size int64) {
		rel, _ := filepath.Rel(root, path)
		if !st.IsDir() {
			rel = filepath.Base(path)
		}
		base := filepath.Base(path)
		ext := strings.ToLower(filepath.Ext(path))
		kind := textExt[ext]
		if k, ok := textNames[base]; ok {
			kind = k
		}
		switch {
		case base == ".env" || strings.HasPrefix(base, ".env."):
			return // may hold secrets; never read
		case keyExt[ext] || base == "authorized_keys" || base == "known_hosts" || strings.HasPrefix(base, "id_"):
			rep.Files++
			rep.Hits = append(rep.Hits, scanKeyFile(path, rel)...)
		case ext == ".asc" || ext == ".gpg":
			rep.Files++
			if b, err := os.ReadFile(path); err == nil && len(b) < 1<<20 {
				if keys, err := ParsePGP(b, "file"); err == nil {
					for _, k := range keys {
						sev := map[bool]string{true: "warn", false: "info"}[k.IsP256]
						if k.PQ {
							sev = "pass"
						}
						rep.Hits = append(rep.Hits, ScanHit{File: rel, Kind: "key", Severity: sev, Rule: "pgp-key", Title: k.Kind + ": " + k.Algorithm, Algo: k.Algorithm})
					}
				}
			}
		case base == "go.mod" || base == "package.json" || base == ".nvmrc" || base == ".node-version" || base == "Dockerfile":
			rep.Files++
			rep.Hits = append(rep.Hits, scanManifest(path, rel, base)...)
			if base == "Dockerfile" {
				rep.Hits = append(rep.Hits, scanText(path, rel, kind)...)
			}
		case kind != "" && size <= 2<<20:
			rep.Files++
			rep.Hits = append(rep.Hits, scanText(path, rel, kind)...)
		case kind == "" && size > 1024 && size <= 200<<20:
			if hits, ok := scanBinary(path, rel); ok {
				rep.Files++
				rep.Hits = append(rep.Hits, hits...)
			}
		default:
			rep.Skipped++
		}
	}
	if !st.IsDir() {
		visit(root, st.Size())
	} else {
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != root && (skipDirs[d.Name()] || (strings.HasPrefix(d.Name(), ".") && d.Name() != ".github")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			visit(path, info.Size())
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	rank := map[string]int{"fail": 0, "warn": 1, "info": 2, "pass": 3}
	sort.SliceStable(rep.Hits, func(i, j int) bool {
		a, b := rep.Hits[i], rep.Hits[j]
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	for _, h := range rep.Hits {
		rep.Counts[h.Severity]++
	}
	return rep, nil
}

func clipMatch(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 140 {
		s = s[:140] + "…"
	}
	return s
}

func scanText(path, rel, kind string) []ScanHit {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var hits []ScanHit
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 256<<10), 256<<10)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		for _, r := range lineRules {
			if r.id == "es256" && kind != "code" && kind != "config" {
				continue
			}
			if !r.re.MatchString(line) || (r.unless != nil && r.unless.MatchString(line)) {
				continue
			}
			hits = append(hits, ScanHit{File: rel, Line: n, Kind: kind, Severity: r.sev, Rule: r.id, Title: r.title, Match: clipMatch(line), Algo: r.algo})
		}
	}
	return hits
}

func versionLess(have string, wantMajor, wantMinor int) bool {
	parts := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(have, "go"), "v"), ".", 3)
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	min := 0
	if len(parts) > 1 {
		min, _ = strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	}
	return maj < wantMajor || (maj == wantMajor && min < wantMinor)
}

var (
	goDirectiveRe = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+)`)
	fromRe        = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--\S+\s+)*(?:docker\.io/)?(?:library/)?(golang|node):(\d+(?:\.\d+)?)`)
	nodeMajorRe   = regexp.MustCompile(`(\d+)`)
)

func scanManifest(path, rel, base string) []ScanHit {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 2<<20 {
		return nil
	}
	var hits []ScanHit
	oldGo := func(v string, line int) {
		if versionLess(v, 1, 24) {
			hits = append(hits, ScanHit{File: rel, Line: line, Kind: "dependency", Severity: "info", Rule: "go-version",
				Title: "Go " + v + ": X25519MLKEM768 is on by default from Go 1.24", Match: "go " + v})
		}
	}
	oldNode := func(v string, line int) {
		m := nodeMajorRe.FindString(v)
		if maj, err := strconv.Atoi(m); err == nil && maj < 22 {
			hits = append(hits, ScanHit{File: rel, Line: line, Kind: "dependency", Severity: "info", Rule: "node-version",
				Title: "Node.js " + v + ": post-quantum TLS needs a release bundling OpenSSL 3.5 (current 22 and 24 lines)", Match: v})
		}
	}
	switch base {
	case "go.mod":
		if m := goDirectiveRe.FindSubmatchIndex(b); m != nil {
			oldGo(string(b[m[2]:m[3]]), bytes.Count(b[:m[0]], []byte("\n"))+1)
		}
	case "package.json":
		var pj struct {
			Engines struct {
				Node string `json:"node"`
			} `json:"engines"`
		}
		if json.Unmarshal(b, &pj) == nil && pj.Engines.Node != "" {
			oldNode(pj.Engines.Node, 0)
		}
	case ".nvmrc", ".node-version":
		oldNode(strings.TrimSpace(string(b)), 1)
	case "Dockerfile":
		for _, m := range fromRe.FindAllSubmatchIndex(b, -1) {
			line := bytes.Count(b[:m[0]], []byte("\n")) + 1
			img, v := string(b[m[2]:m[3]]), string(b[m[4]:m[5]])
			if img == "golang" {
				oldGo(v, line)
			} else {
				oldNode(v, line)
			}
		}
	}
	return hits
}

func keyAlgo(pub any) (string, bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		n := "ECDSA " + k.Curve.Params().Name
		return n, k.Curve.Params().Name == "P-256"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen()), false
	case ed25519.PublicKey:
		return "Ed25519", false
	}
	return fmt.Sprintf("%T", pub), false
}

func scanKeyFile(path, rel string) []ScanHit {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return nil
	}
	var hits []ScanHit
	add := func(sev, rule, title, algo string) {
		hits = append(hits, ScanHit{File: rel, Kind: "key", Severity: sev, Rule: rule, Title: title, Algo: algo})
	}
	if bytes.Contains(b, []byte("ssh-")) || bytes.Contains(b, []byte("ecdsa-sha2-")) {
		for _, k := range ParseAuthorizedKeys(string(b), "file") {
			sev := "info"
			if k.IsP256 {
				sev = "warn"
			}
			add(sev, "ssh-key", "SSH key: "+k.Algorithm, k.Algorithm)
		}
		if len(hits) > 0 {
			return hits
		}
	}
	rest := b
	found := false
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		found = true
		hits = append(hits, pemHit(blk, rel)...)
	}
	if !found { // maybe DER
		if c, err := x509.ParseCertificate(b); err == nil {
			hits = append(hits, certHit(c, rel))
		}
	}
	return hits
}

func certHit(c *x509.Certificate, rel string) ScanHit {
	kt, p256 := describeKey(c)
	h := ScanHit{File: rel, Kind: "certificate", Severity: "info", Rule: "cert", Algo: kt,
		Title: "Certificate " + nameOf(c.Subject.CommonName, c.Subject.Organization) + ": " + kt}
	switch {
	case p256 && c.IsCA && string(c.RawIssuer) == string(c.RawSubject):
		h.Severity, h.Rule, h.Title = "fail", "p256-root", "P-256 root CA certificate "+nameOf(c.Subject.CommonName, c.Subject.Organization)+": Windows stops trusting P-256 roots on 23 February 2027"
	case p256 && c.IsCA:
		h.Severity, h.Rule, h.Title = "fail", "p256-ca", "P-256 CA certificate "+nameOf(c.Subject.CommonName, c.Subject.Organization)+": Chrome and Edge stop trusting chains through it on 15 March 2027"
	case p256:
		h.Severity, h.Rule = "warn", "p256-leaf"
	}
	return h
}

func pemHit(blk *pem.Block, rel string) []ScanHit {
	switch blk.Type {
	case "CERTIFICATE":
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			return []ScanHit{certHit(c, rel)}
		}
	case "PUBLIC KEY":
		if pub, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
			a, p256 := keyAlgo(pub)
			return []ScanHit{{File: rel, Kind: "key", Severity: map[bool]string{true: "warn", false: "info"}[p256], Rule: "public-key", Title: "Public key: " + a, Algo: a}}
		}
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
		a := ""
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				a, _ = keyAlgo(s.Public())
			}
		} else if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			a, _ = keyAlgo(&k.PublicKey)
		} else if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			a, _ = keyAlgo(&k.PublicKey)
		}
		title := "Private key file"
		if a != "" {
			title += ": " + a
		}
		h := ScanHit{File: rel, Kind: "key", Severity: "warn", Rule: "private-key", Title: title + " (make sure it belongs in this folder)", Algo: a}
		return []ScanHit{h}
	}
	return nil
}

var opensslVerRe = regexp.MustCompile(`OpenSSL (\d+)\.(\d+)\.(\d+)`)

func scanBinary(path, rel string) ([]ScanHit, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	magic := make([]byte, 4)
	_, err = f.Read(magic)
	f.Close()
	if err != nil {
		return nil, false
	}
	isBin := bytes.Equal(magic, []byte("\x7fELF")) || bytes.Equal(magic[:2], []byte("MZ")) ||
		bytes.Equal(magic, []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(magic, []byte{0xca, 0xfe, 0xba, 0xbe})
	if !isBin {
		return nil, false
	}
	var hits []ScanHit
	if bi, err := buildinfo.ReadFile(path); err == nil {
		if versionLess(bi.GoVersion, 1, 24) {
			hits = append(hits, ScanHit{File: rel, Kind: "binary", Severity: "info", Rule: "go-binary",
				Title: "Built with " + bi.GoVersion + ": no X25519MLKEM768 by default (Go 1.24+)", Match: bi.GoVersion})
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return hits, true
	}
	if m := opensslVerRe.FindSubmatch(b); m != nil {
		maj, _ := strconv.Atoi(string(m[1]))
		min, _ := strconv.Atoi(string(m[2]))
		if maj < 3 || (maj == 3 && min < 5) {
			hits = append(hits, ScanHit{File: rel, Kind: "binary", Severity: "info", Rule: "openssl-version",
				Title: "Contains " + string(m[0]) + ": ML-KEM key exchange arrived in OpenSSL 3.5", Match: string(m[0])})
		}
	}
	if bytes.Contains(b, []byte("X25519MLKEM768")) || bytes.Contains(b, []byte("mlkem768x25519")) {
		hits = append(hits, ScanHit{File: rel, Kind: "binary", Severity: "pass", Rule: "pq", Title: "Binary includes hybrid ML-KEM key exchange"})
	}
	return hits, true
}
