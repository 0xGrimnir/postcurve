package check

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// Signed results: a check result wrapped in a compact JWS (RFC 7515) signed
// with Ed25519 (RFC 8037), verifiable against a published JWKS.

var b64 = base64.RawURLEncoding

// Signer signs results with one Ed25519 key.
type Signer struct {
	Issuer string
	key    ed25519.PrivateKey
	kid    string
}

// LoadOrCreateSigner reads a hex-encoded 32-byte seed from path, creating it
// (mode 0600) if it doesn't exist.
func LoadOrCreateSigner(path, issuer string) (*Signer, error) {
	var seed []byte
	if b, err := os.ReadFile(path); err == nil {
		seed, err = hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("signing key file is corrupt")
		}
	} else {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
			return nil, err
		}
	}
	return NewSigner(ed25519.NewKeyFromSeed(seed), issuer), nil
}

// NewSigner wraps a key.
func NewSigner(k ed25519.PrivateKey, issuer string) *Signer {
	return &Signer{Issuer: issuer, key: k, kid: thumbprint(k.Public().(ed25519.PublicKey))}
}

// thumbprint is the RFC 7638 JWK thumbprint of an Ed25519 public key.
func thumbprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(pub) + `"}`))
	return b64.EncodeToString(h[:])
}

// JWKS returns the public key set to publish.
func (s *Signer) JWKS() map[string]any {
	return map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(s.key.Public().(ed25519.PublicKey)),
		"kid": s.kid, "alg": "EdDSA", "use": "sig",
	}}}
}

// Attestation is the signed payload.
type Attestation struct {
	Issuer   string          `json:"iss"`
	IssuedAt int64           `json:"iat"`
	Subject  string          `json:"sub"`
	Kind     string          `json:"kind"` // https | domain | chain | keys
	Result   json.RawMessage `json:"result"`
}

// Sign returns a compact JWS over the result.
func (s *Signer) Sign(subject, kind string, result any) (string, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(Attestation{Issuer: s.Issuer, IssuedAt: time.Now().Unix(), Subject: subject, Kind: kind, Result: raw})
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": s.kid, "typ": "postcurve-result+jws"})
	signing := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	return signing + "." + b64.EncodeToString(ed25519.Sign(s.key, []byte(signing))), nil
}

// VerifyJWS checks a compact JWS against a JWKS document and returns the payload.
func VerifyJWS(jws string, jwks []byte) (*Attestation, error) {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	var hdr struct {
		Alg, Kid string
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "EdDSA" {
		return nil, errors.New("unsupported JWS header (want EdDSA)")
	}
	var set struct {
		Keys []struct{ Kty, Crv, X, Kid string }
	}
	if err := json.Unmarshal(jwks, &set); err != nil {
		return nil, errors.New("couldn't read the key set")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad signature encoding")
	}
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || (hdr.Kid != "" && k.Kid != hdr.Kid) {
			continue
		}
		pub, err := b64.DecodeString(k.X)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
			pb, err := b64.DecodeString(parts[1])
			if err != nil {
				return nil, err
			}
			var a Attestation
			if err := json.Unmarshal(pb, &a); err != nil {
				return nil, err
			}
			return &a, nil
		}
	}
	return nil, errors.New("signature does not match any published key")
}
