package flux

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"
)

const (
	credentialAudience = "flux"
	credentialPurpose  = "node-control-channel"
)

// CredentialClaims are the verified claims of a Sentinel credential.
type CredentialClaims struct {
	Subject      string
	Capabilities []string
	ProtocolMin  uint32
	ProtocolMax  uint32
	IssuedAt     int64
	ExpiresAt    int64
}

// CredentialErrorKind is why a credential was refused.
type CredentialErrorKind int

const (
	CredentialFormat CredentialErrorKind = iota + 1
	CredentialAlgorithm
	CredentialKeyID
	CredentialSignature
	CredentialClaimsInvalid
	CredentialLifetime
)

func (k CredentialErrorKind) String() string {
	switch k {
	case CredentialFormat:
		return "Format"
	case CredentialAlgorithm:
		return "Algorithm"
	case CredentialKeyID:
		return "KeyId"
	case CredentialSignature:
		return "Signature"
	case CredentialClaimsInvalid:
		return "Claims"
	case CredentialLifetime:
		return "Lifetime"
	}
	return "Unknown"
}

// CredentialError is a refused credential.
type CredentialError struct{ Kind CredentialErrorKind }

func (e *CredentialError) Error() string { return "invalid Flux credential: " + e.Kind.String() }

type credentialHeader struct {
	Algorithm string  `json:"alg"`
	KeyID     *string `json:"kid"`
}

type credentialClaimsJSON struct {
	Issuer       string   `json:"iss"`
	Audience     string   `json:"aud"`
	Purpose      string   `json:"purpose"`
	Subject      string   `json:"sub"`
	ID           string   `json:"jti"`
	IssuedAt     int64    `json:"iat"`
	NotBefore    int64    `json:"nbf"`
	ExpiresAt    int64    `json:"exp"`
	Capabilities []string `json:"caps"`
	ProtocolMin  uint32   `json:"pmin"`
	ProtocolMax  uint32   `json:"pmax"`
}

type verifyingKey struct {
	id  string
	key ed25519.PublicKey
}

// CredentialVerifier verifies the EdDSA credentials that Coolify signs for
// a Sentinel.
type CredentialVerifier struct {
	// Trusted signing keys by key ID. A second key lets credentials signed
	// with the old and the new key both verify during a key rotation.
	keys        []verifyingKey
	issuer      string
	maxLifetime time.Duration
}

func NewCredentialVerifier(keyID string, key [32]byte, issuer string, maxLifetime time.Duration) *CredentialVerifier {
	return &CredentialVerifier{
		keys:        []verifyingKey{{id: keyID, key: ed25519.PublicKey(key[:])}},
		issuer:      issuer,
		maxLifetime: maxLifetime,
	}
}

// WithAdditionalKey also accepts credentials signed with key, for example
// the previous signing key while Coolify switches to a new one.
func (v *CredentialVerifier) WithAdditionalKey(keyID string, key [32]byte) *CredentialVerifier {
	v.keys = append(v.keys, verifyingKey{id: keyID, key: ed25519.PublicKey(key[:])})
	return v
}

func (v *CredentialVerifier) Verify(token string) (CredentialClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return CredentialClaims{}, &CredentialError{CredentialFormat}
	}
	var header credentialHeader
	if err := decodeCredentialJSON(parts[0], &header); err != nil {
		return CredentialClaims{}, err
	}
	if header.Algorithm != "EdDSA" {
		return CredentialClaims{}, &CredentialError{CredentialAlgorithm}
	}
	var key ed25519.PublicKey
	for _, candidate := range v.keys {
		if header.KeyID != nil && *header.KeyID == candidate.id {
			key = candidate.key
			break
		}
	}
	if key == nil {
		return CredentialClaims{}, &CredentialError{CredentialKeyID}
	}
	signature, err := decodeBase64URL(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return CredentialClaims{}, &CredentialError{CredentialFormat}
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), signature) {
		return CredentialClaims{}, &CredentialError{CredentialSignature}
	}
	var claims credentialClaimsJSON
	if err := decodeCredentialJSON(parts[1], &claims); err != nil {
		return CredentialClaims{}, err
	}
	now := time.Now().Unix()
	valid := claims.Issuer == v.issuer &&
		claims.Audience == credentialAudience &&
		claims.Purpose == credentialPurpose &&
		claims.Subject != "" &&
		claims.ID != "" &&
		claims.ProtocolMin > 0 &&
		claims.ProtocolMin <= claims.ProtocolMax &&
		len(claims.Capabilities) > 0 &&
		validCapabilityClaims(claims.Capabilities) &&
		claims.IssuedAt <= now+30 &&
		claims.NotBefore <= now &&
		claims.ExpiresAt > now
	if !valid {
		return CredentialClaims{}, &CredentialError{CredentialClaimsInvalid}
	}
	lifetime, overflow := subtractInt64(claims.ExpiresAt, claims.IssuedAt)
	if overflow || lifetime <= 0 || uint64(lifetime) > uint64(v.maxLifetime/time.Second) {
		return CredentialClaims{}, &CredentialError{CredentialLifetime}
	}
	return CredentialClaims{
		Subject:      claims.Subject,
		Capabilities: claims.Capabilities,
		ProtocolMin:  claims.ProtocolMin,
		ProtocolMax:  claims.ProtocolMax,
		IssuedAt:     claims.IssuedAt,
		ExpiresAt:    claims.ExpiresAt,
	}, nil
}

func validCapabilityClaims(capabilities []string) bool {
	for _, capability := range capabilities {
		if capability == "" || capability == "*" {
			return false
		}
	}
	return true
}

func subtractInt64(left, right int64) (int64, bool) {
	difference := left - right
	overflow := (right < 0 && difference < left) || (right > 0 && difference > left)
	return difference, overflow
}

func decodeCredentialJSON(part string, target any) error {
	data, err := decodeBase64URL(part)
	if err != nil {
		return &CredentialError{CredentialFormat}
	}
	if err := decodeStrict(data, target); err != nil {
		return &CredentialError{CredentialFormat}
	}
	return nil
}

// decodeBase64URL accepts unpadded URL-safe base64 with zero trailing bits
// only, and no line breaks, like the base64 crate.
func decodeBase64URL(value string) ([]byte, error) {
	return decodeBase64Strict(base64.RawURLEncoding, value)
}

func decodeBase64Strict(encoding *base64.Encoding, value string) ([]byte, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, base64.CorruptInputError(strings.IndexAny(value, "\r\n"))
	}
	return encoding.Strict().DecodeString(value)
}
