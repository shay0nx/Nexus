package facade

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	nxcrypto "nexus/internal/crypto"
)

const (
	shareTokenPrefix = "nexus1."
	rawIDByteLen     = 16
	rootSecretLen    = 32
	sharePayloadLen  = rawIDByteLen + rootSecretLen

	infoShareX25519   = "nexus/share/x25519/v1"
	infoShareMLKEM768 = "nexus/share/mlkem768/v1"
	infoShareEd25519  = "nexus/share/ed25519/v1"
	infoMetaKey       = "nexus/meta-key/v1"
)

// ErrInvalidShareToken is returned when a share token or share link cannot be parsed.
var ErrInvalidShareToken = errors.New("facade: invalid share token")

// [SADP: SRP - Single Responsibility Principle]
// GenerateShareSecrets creates a fresh random raw file ID (16 bytes) and 256-bit root secret
// (32 bytes), encoding them into a compact single-line zero-knowledge share token ("nexus1.<b64url>").
// Neither rawID nor rootSecret is ever transmitted to the Coordinator or Storage Nodes.
func GenerateShareSecrets() (rawIDHex string, rootSecret []byte, token string, err error) {
	payload := make([]byte, sharePayloadLen)
	if _, err := rand.Read(payload); err != nil {
		return "", nil, "", fmt.Errorf("facade: generate share secrets: %w", err)
	}
	rawIDBytes := payload[:rawIDByteLen]
	rootSecret = make([]byte, rootSecretLen)
	copy(rootSecret, payload[rawIDByteLen:])

	rawIDHex = hex.EncodeToString(rawIDBytes)
	token = shareTokenPrefix + base64.RawURLEncoding.EncodeToString(payload)
	return rawIDHex, rootSecret, token, nil
}

// ParseShareToken decodes either a compact share token ("nexus1.<payload>") or a share link
// ("nexus://<payload>" / "nexus://v1/<payload>") into rawIDHex and rootSecret.
func ParseShareToken(token string) (rawIDHex string, rootSecret []byte, err error) {
	s := strings.TrimSpace(token)
	var encoded string
	switch {
	case strings.HasPrefix(s, shareTokenPrefix):
		encoded = strings.TrimPrefix(s, shareTokenPrefix)
	case strings.HasPrefix(s, "nexus://v1/"):
		encoded = strings.TrimPrefix(s, "nexus://v1/")
	case strings.HasPrefix(s, "nexus://"):
		encoded = strings.TrimPrefix(s, "nexus://")
	default:
		return "", nil, fmt.Errorf("%w: missing nexus1. or nexus:// prefix", ErrInvalidShareToken)
	}

	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", nil, fmt.Errorf("%w: base64url decode: %v", ErrInvalidShareToken, err)
	}
	if len(payload) != sharePayloadLen {
		return "", nil, fmt.Errorf("%w: expected %d decoded bytes, got %d", ErrInvalidShareToken, sharePayloadLen, len(payload))
	}

	rawIDHex = hex.EncodeToString(payload[:rawIDByteLen])
	rootSecret = make([]byte, rootSecretLen)
	copy(rootSecret, payload[rawIDByteLen:])
	return rawIDHex, rootSecret, nil
}

// deriveShareKeys deterministically derives the Hybrid Post-Quantum recipient keypair
// (X25519 + ML-KEM-768) and the Ed25519 manifest signing keypair from rootSecret via HKDF-SHA256.
//
// This keeps the share token compact (71 chars) while genuinely executing KeyEncapsulator
// (X25519 + ML-KEM-768) to wrap each upload's ephemeral file key and authenticating the expected
// Ed25519 public key against a potentially untrusted Coordinator.
func deriveShareKeys(rootSecret []byte) (*nxcrypto.HybridPrivateKey, ed25519.PublicKey, ed25519.PrivateKey, error) {
	if len(rootSecret) != rootSecretLen {
		return nil, nil, nil, fmt.Errorf("%w: invalid root secret length %d", ErrInvalidShareToken, len(rootSecret))
	}

	xSeed, err := hkdf.Key(sha256.New, rootSecret, nil, infoShareX25519, 32)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("facade: derive x25519 seed: %w", err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xSeed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("facade: parse x25519 private key: %w", err)
	}

	mlSeed, err := hkdf.Key(sha256.New, rootSecret, nil, infoShareMLKEM768, mlkem.SeedSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("facade: derive mlkem768 seed: %w", err)
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(mlSeed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("facade: parse mlkem768 decapsulation key: %w", err)
	}

	edSeed, err := hkdf.Key(sha256.New, rootSecret, nil, infoShareEd25519, ed25519.SeedSize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("facade: derive ed25519 seed: %w", err)
	}
	signPriv := ed25519.NewKeyFromSeed(edSeed)
	signPub := signPriv.Public().(ed25519.PublicKey)

	return &nxcrypto.HybridPrivateKey{
		X25519: xPriv,
		MLKEM:  mlPriv,
	}, signPub, signPriv, nil
}
