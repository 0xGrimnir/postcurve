package check

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Public keys people publish: SSH and PGP keys on GitHub and GitLab
// accounts, and the PGP key for an email address.

// Key sources. Overridable for tests.
var (
	GitHubBase    = "https://github.com"
	GitLabBase    = "https://gitlab.com"
	KeyserverBase = "https://keys.openpgp.org"
)

// PublicKey describes one published key.
type PublicKey struct {
	Source    string `json:"source"`         // e.g. "GitHub SSH", "WKD"
	Kind      string `json:"kind"`           // SSH | PGP primary | PGP subkey
	Algorithm string `json:"algorithm"`      // e.g. "ECDSA P-256", "RSA", "Ed25519"
	Bits      int    `json:"bits,omitempty"` // RSA/DSA size
	IsP256    bool   `json:"isP256"`
	PQ        bool   `json:"pq"`
	ID        string `json:"id,omitempty"` // fingerprint prefix or comment
}

// KeysReport is the answer for one account or email address.
type KeysReport struct {
	Subject   string      `json:"subject"`
	Kind      string      `json:"kind"` // github | gitlab | email
	CheckedAt time.Time   `json:"checkedAt"`
	Verdict   string      `json:"verdict"`
	Summary   string      `json:"summary"`
	Keys      []PublicKey `json:"keys"`
	Findings  []Finding   `json:"findings"`
	Notes     []string    `json:"notes,omitempty"`
}

var (
	githubUserRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	gitlabUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
)

func plainGet(ctx context.Context, u string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "PostCurve/1.0 (+https://postcurve.dev)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// CheckAccountKeys reads the SSH and PGP keys a GitHub or GitLab user publishes.
func (ck *Checker) CheckAccountKeys(ctx context.Context, provider, user string) (*KeysReport, error) {
	user = strings.TrimPrefix(strings.TrimSpace(user), "@")
	var base, label string
	switch provider {
	case "github":
		if !githubUserRe.MatchString(user) {
			return nil, errors.New("that isn't a valid GitHub username")
		}
		base, label = GitHubBase, "GitHub"
	case "gitlab":
		if !gitlabUserRe.MatchString(user) {
			return nil, errors.New("that isn't a valid GitLab username")
		}
		base, label = GitLabBase, "GitLab"
	default:
		return nil, errors.New("provider must be github or gitlab")
	}
	rep := &KeysReport{Subject: user, Kind: provider, CheckedAt: time.Now().UTC(), Keys: []PublicKey{}, Findings: []Finding{}}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var sshErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer func() { recovered("SSH key lookup", recover()) }()
		b, code, err := plainGet(ctx, base+"/"+url.PathEscape(user)+".keys")
		if err != nil || code != 200 {
			if code == 404 {
				err = errors.New(label + " has no user called " + user)
			} else if err == nil {
				err = fmt.Errorf("%s returned HTTP %d", label, code)
			}
			mu.Lock()
			sshErr = err
			mu.Unlock()
			return
		}
		keys := ParseAuthorizedKeys(string(b), label+" SSH")
		mu.Lock()
		rep.Keys = append(rep.Keys, keys...)
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		defer func() { recovered("PGP key lookup", recover()) }()
		b, code, err := plainGet(ctx, base+"/"+url.PathEscape(user)+".gpg")
		if err != nil || code != 200 {
			return
		}
		keys, _ := ParsePGP(b, label+" PGP")
		mu.Lock()
		rep.Keys = append(rep.Keys, keys...)
		mu.Unlock()
	}()
	wg.Wait()
	if sshErr != nil && len(rep.Keys) == 0 {
		return nil, sshErr
	}
	judgeKeys(rep)
	return rep, nil
}

// CheckEmailKeys finds the PGP key for an email address through Web Key
// Directory (the domain's own server) and keys.openpgp.org.
func (ck *Checker) CheckEmailKeys(ctx context.Context, email string) (*KeysReport, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(email))
	if err != nil || strings.Count(a.Address, "@") != 1 {
		return nil, errors.New("enter an email address like name@example.com")
	}
	local, domain, _ := strings.Cut(a.Address, "@")
	domain, err = NormalizeHost(domain)
	if err != nil {
		return nil, err
	}
	addr := local + "@" + domain
	rep := &KeysReport{Subject: addr, Kind: "email", CheckedAt: time.Now().UTC(), Keys: []PublicKey{}, Findings: []Finding{}}
	h := sha1.Sum([]byte(strings.ToLower(local)))
	hu := zbase32(h[:])
	q := "?l=" + url.QueryEscape(local)
	sources := []struct{ label, url string }{
		{"WKD", "https://openpgpkey." + domain + "/.well-known/openpgpkey/" + domain + "/hu/" + hu + q},
		{"WKD", "https://" + domain + "/.well-known/openpgpkey/hu/" + hu + q},
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := map[string]bool{}
	for _, src := range sources {
		wg.Add(1)
		go func(label, u string) {
			defer wg.Done()
			defer func() { recovered("WKD lookup", recover()) }()
			var b []byte
			err := ck.getBytes(ctx, u, &b)
			if err != nil || len(b) == 0 {
				return
			}
			keys, err := ParsePGP(b, label)
			if err != nil || len(keys) == 0 {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if !found["WKD"] {
				found["WKD"] = true
				rep.Keys = append(rep.Keys, keys...)
			}
		}(src.label, src.url)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { recovered("keyserver lookup", recover()) }()
		b, code, err := plainGet(ctx, KeyserverBase+"/vks/v1/by-email/"+url.PathEscape(addr))
		if err != nil || code != 200 {
			return
		}
		keys, _ := ParsePGP(b, "keys.openpgp.org")
		mu.Lock()
		rep.Keys = append(rep.Keys, keys...)
		mu.Unlock()
	}()
	wg.Wait()
	if len(rep.Keys) == 0 {
		rep.Notes = append(rep.Notes, "Looked in "+domain+"'s Web Key Directory and on keys.openpgp.org.")
	}
	judgeKeys(rep)
	return rep, nil
}

// getBytes fetches a URL through the Guard (for domain-controlled WKD servers).
func (ck *Checker) getBytes(ctx context.Context, u string, out *[]byte) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	b, err := fetch(ctx, ck.safeClient(), u, 512<<10)
	*out = b
	return err
}

func judgeKeys(rep *KeysReport) {
	add := func(f Finding) { rep.Findings = append(rep.Findings, f) }
	if len(rep.Keys) == 0 {
		rep.Verdict, rep.Summary = "info", "No published keys found."
		add(Finding{ID: "keys-none", Severity: "info", Title: "No public keys found for " + rep.Subject,
			Detail: "Nothing is published here, so there's nothing to check."})
		return
	}
	var p256, weak, mid, pq, encClassical []string
	for _, k := range rep.Keys {
		label := k.Source + ": " + k.Algorithm
		if k.Bits > 0 && !strings.Contains(k.Algorithm, fmt.Sprint(k.Bits)) {
			label += fmt.Sprintf(" %d-bit", k.Bits)
		}
		if k.ID != "" {
			label += " (" + k.ID + ")"
		}
		switch {
		case k.PQ:
			pq = append(pq, label)
		case k.IsP256:
			p256 = append(p256, label)
		case strings.HasPrefix(k.Algorithm, "DSA") || (strings.HasPrefix(k.Algorithm, "RSA") && k.Bits > 0 && k.Bits < 2048) || (strings.HasPrefix(k.Algorithm, "ElGamal") && k.Bits < 2048):
			weak = append(weak, label)
		case strings.HasPrefix(k.Algorithm, "RSA") && k.Bits > 0 && k.Bits < 3072:
			mid = append(mid, label)
		}
		if k.Kind == "PGP subkey" && !k.PQ && (strings.Contains(k.Algorithm, "ECDH") || strings.Contains(k.Algorithm, "X25519") || strings.Contains(k.Algorithm, "X448") || strings.HasPrefix(k.Algorithm, "RSA") || strings.HasPrefix(k.Algorithm, "ElGamal")) {
			encClassical = append(encClassical, label)
		}
	}
	if len(weak) > 0 {
		add(Finding{ID: "keys-weak", Severity: "fail", Title: "Weak keys: " + strings.Join(weak, "; "),
			Detail: "DSA and RSA keys shorter than 2048 bits are below every current recommendation.",
			Fix:    []string{"Generate a new Ed25519 key (ssh-keygen -t ed25519), add it, and delete the weak one."}})
	}
	if len(p256) > 0 {
		add(Finding{ID: "keys-p256", Severity: "warn", Title: "P-256 keys: " + strings.Join(p256, "; "),
			Detail: "These use the curve browsers are moving away from. They still work, but if P-256 is weakened, signatures made with them could be forged.",
			Fix:    []string{"For SSH, add an Ed25519 key (ssh-keygen -t ed25519) or a hardware-backed sk-ssh-ed25519 key, then remove the P-256 one.", "For PGP, create an Ed25519/Curve25519 or post-quantum key and publish it."}})
	}
	if len(mid) > 0 {
		add(Finding{ID: "keys-rsa2048", Severity: "info", Title: "RSA keys under 3072 bits: " + strings.Join(mid, "; "),
			Detail: "Fine today. NSA's interim guidance is RSA-3072 or larger."})
	}
	if len(encClassical) > 0 {
		add(Finding{ID: "keys-pgp-hndl", Severity: "warn", Title: "PGP encryption keys are classical only",
			Detail: "Mail encrypted to " + strings.Join(encClassical, "; ") + " can be stored today and decrypted once a large quantum computer exists. The OpenPGP post-quantum standard adds ML-KEM-768 + X25519 encryption keys.",
			Fix:    []string{"If your OpenPGP software supports it (for example GnuPG 2.5 or later), add a post-quantum encryption subkey and republish your key."}})
	}
	if len(pq) > 0 {
		add(Finding{ID: "keys-pq", Severity: "pass", Title: "Post-quantum keys: " + strings.Join(pq, "; "),
			Detail: "These keys use ML-KEM, ML-DSA or SLH-DSA."})
	}
	if len(weak)+len(p256)+len(encClassical) == 0 {
		add(Finding{ID: "keys-ok", Severity: "pass", Title: fmt.Sprintf("%d key(s), none weak or P-256", len(rep.Keys)),
			Detail: "Signing keys like these aren't at record-now, decrypt-later risk; plan to add post-quantum keys as tools support them."})
	}
	rep.Verdict = sectionStatus(rep.Findings)
	rep.Summary = map[string]string{"fail": "Weak keys published.", "warn": "Keys worth replacing.", "pass": "No weak or P-256 keys.", "info": "Keys checked."}[rep.Verdict]
}

// ParseAuthorizedKeys reads OpenSSH public key lines.
func ParseAuthorizedKeys(text, source string) []PublicKey {
	var out []PublicKey
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		// authorized_keys lines may start with options; find the key type.
		isType := func(s string) bool {
			return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-")
		}
		i := 0
		for i < len(f) && !isType(f[i]) {
			i++
		}
		if i+1 >= len(f) {
			continue // no key type, or nothing after it
		}
		blob, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil {
			continue
		}
		k := describeSSHKey(f[i], blob)
		k.Source, k.Kind = source, "SSH"
		if len(f) > i+2 {
			k.ID = strings.Join(f[i+2:], " ")
		}
		out = append(out, k)
	}
	return out
}

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func describeSSHKey(typ string, blob []byte) PublicKey {
	k := PublicKey{Algorithm: typ}
	t := strings.TrimSuffix(typ, "-cert-v01@openssh.com")
	switch {
	case t == "ssh-rsa":
		_, rest, _ := sshString(blob)
		_, rest, _ = sshString(rest) // e
		if n, _, ok := sshString(rest); ok {
			k.Bits = new(big.Int).SetBytes(n).BitLen()
		}
		k.Algorithm = "RSA"
	case t == "ssh-dss":
		k.Algorithm, k.Bits = "DSA", 1024
	case t == "ssh-ed25519":
		k.Algorithm = "Ed25519"
	case t == "sk-ssh-ed25519@openssh.com":
		k.Algorithm = "Ed25519 (security key)"
	case t == "ecdsa-sha2-nistp256":
		k.Algorithm, k.IsP256 = "ECDSA P-256", true
	case t == "sk-ecdsa-sha2-nistp256@openssh.com":
		k.Algorithm, k.IsP256 = "ECDSA P-256 (security key)", true
	case t == "ecdsa-sha2-nistp384":
		k.Algorithm = "ECDSA P-384"
	case t == "ecdsa-sha2-nistp521":
		k.Algorithm = "ECDSA P-521"
	case strings.Contains(t, "mldsa") || strings.Contains(t, "slh-dsa") || strings.Contains(t, "sphincs"):
		k.PQ = true
	}
	if t != typ {
		k.Algorithm += " certificate"
	}
	return k
}

func zbase32(b []byte) string {
	const alpha = "ybndrfg8ejkmcpqxot1uwisza345h769"
	var out []byte
	var acc uint32
	bits := 0
	for _, c := range b {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			out = append(out, alpha[(acc>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out = append(out, alpha[(acc<<(5-bits))&31])
	}
	return string(out)
}

var pgpCurveOIDs = map[string]string{
	"2a8648ce3d030107":     "NIST P-256",
	"2b81040022":           "NIST P-384",
	"2b81040023":           "NIST P-521",
	"2b06010401da470f01":   "Ed25519",
	"2b060104019755010501": "Curve25519",
	"2b2403030208010107":   "brainpoolP256r1",
	"2b240303020801010b":   "brainpoolP384r1",
	"2b240303020801010d":   "brainpoolP512r1",
	"2b6571":               "Ed448",
	"2b656f":               "X448",
}

var pgpPQAlgs = map[byte]string{
	30: "ML-DSA-65 + Ed25519", 31: "ML-DSA-87 + Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
	34: "SLH-DSA-SHAKE-256s", 35: "ML-KEM-768 + X25519", 36: "ML-KEM-1024 + X448",
}

// dearmor returns the binary contents of every ASCII-armored block, or the
// input itself if it isn't armored.
func dearmor(b []byte) [][]byte {
	if !bytes.Contains(b, []byte("-----BEGIN PGP")) {
		return [][]byte{b}
	}
	var out [][]byte
	lines := strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "-----BEGIN PGP") {
			continue
		}
		i++
		for i < len(lines) && strings.TrimSpace(lines[i]) != "" && strings.Contains(lines[i], ":") {
			i++ // armor headers
		}
		var body strings.Builder
		for ; i < len(lines) && !strings.HasPrefix(lines[i], "-----END PGP"); i++ {
			l := strings.TrimSpace(lines[i])
			if strings.HasPrefix(l, "=") && len(l) == 5 {
				continue // CRC24
			}
			body.WriteString(l)
		}
		if raw, err := base64.StdEncoding.DecodeString(body.String()); err == nil {
			out = append(out, raw)
		}
	}
	return out
}

// ParsePGP lists the primary keys and subkeys in OpenPGP key data
// (armored or binary). It reads packet headers only; signatures aren't checked.
func ParsePGP(data []byte, source string) ([]PublicKey, error) {
	var out []PublicKey
	for _, raw := range dearmor(data) {
		p := raw
		for len(p) > 0 {
			tag, body, rest, err := pgpPacket(p)
			if err != nil {
				break
			}
			p = rest
			if tag != 6 && tag != 14 {
				continue
			}
			k, ok := describePGPKey(body)
			if !ok {
				continue
			}
			k.Source, k.Kind = source, "PGP primary"
			if tag == 14 {
				k.Kind = "PGP subkey"
			}
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no OpenPGP keys found")
	}
	return out, nil
}

func pgpPacket(p []byte) (tag byte, body, rest []byte, err error) {
	if len(p) < 2 || p[0]&0x80 == 0 {
		return 0, nil, nil, errors.New("bad packet")
	}
	var l, hl int
	if p[0]&0x40 != 0 { // new format
		tag = p[0] & 0x3f
		switch o := p[1]; {
		case o < 192:
			l, hl = int(o), 2
		case o < 224:
			if len(p) < 3 {
				return 0, nil, nil, errors.New("short")
			}
			l, hl = (int(o)-192)<<8+int(p[2])+192, 3
		case o == 255:
			if len(p) < 6 {
				return 0, nil, nil, errors.New("short")
			}
			l, hl = int(binary.BigEndian.Uint32(p[2:])), 6
		default:
			return 0, nil, nil, errors.New("partial lengths aren't used in keys")
		}
	} else {
		tag = (p[0] >> 2) & 0x0f
		switch p[0] & 3 {
		case 0:
			l, hl = int(p[1]), 2
		case 1:
			if len(p) < 3 {
				return 0, nil, nil, errors.New("short")
			}
			l, hl = int(binary.BigEndian.Uint16(p[1:])), 3
		case 2:
			if len(p) < 5 {
				return 0, nil, nil, errors.New("short")
			}
			l, hl = int(binary.BigEndian.Uint32(p[1:])), 5
		default:
			return 0, nil, nil, errors.New("indeterminate length")
		}
	}
	if l < 0 || hl+l > len(p) {
		return 0, nil, nil, errors.New("short packet")
	}
	return tag, p[hl : hl+l], p[hl+l:], nil
}

func describePGPKey(b []byte) (PublicKey, bool) {
	if len(b) < 6 {
		return PublicKey{}, false
	}
	ver := b[0]
	var algo byte
	var mat []byte
	switch ver {
	case 4:
		algo, mat = b[5], b[6:]
	case 5, 6:
		if len(b) < 10 {
			return PublicKey{}, false
		}
		algo, mat = b[5], b[10:]
	case 3:
		if len(b) < 8 {
			return PublicKey{}, false
		}
		algo, mat = b[7], b[8:]
	default:
		return PublicKey{}, false
	}
	k := PublicKey{}
	mpiBits := func() int {
		if len(mat) < 2 {
			return 0
		}
		return int(binary.BigEndian.Uint16(mat))
	}
	oid := func() string {
		if len(mat) < 1 || int(mat[0]) >= len(mat) {
			return ""
		}
		return pgpCurveOIDs[hex.EncodeToString(mat[1:1+int(mat[0])])]
	}
	switch algo {
	case 1, 2, 3:
		k.Algorithm, k.Bits = "RSA", mpiBits()
	case 17:
		k.Algorithm, k.Bits = "DSA", mpiBits()
	case 16, 20:
		k.Algorithm, k.Bits = "ElGamal", mpiBits()
	case 18:
		k.Algorithm = "ECDH " + oid()
	case 19:
		k.Algorithm = "ECDSA " + oid()
	case 22:
		k.Algorithm = "EdDSA " + oid()
	case 25:
		k.Algorithm = "X25519"
	case 26:
		k.Algorithm = "X448"
	case 27:
		k.Algorithm = "Ed25519"
	case 28:
		k.Algorithm = "Ed448"
	default:
		if n, ok := pgpPQAlgs[algo]; ok {
			k.Algorithm, k.PQ = n, true
		} else {
			k.Algorithm = fmt.Sprintf("algorithm %d", algo)
		}
	}
	k.Algorithm = strings.TrimSpace(k.Algorithm)
	k.IsP256 = strings.HasSuffix(k.Algorithm, "NIST P-256")
	return k, true
}
