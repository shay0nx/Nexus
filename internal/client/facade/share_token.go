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
	shareTokenPrefix     = "nexus1."
	delegatedSharePrefix = "nxs1."
	rawIDByteLen         = 16
	rootSecretLen        = 32
	sharePayloadLen      = rawIDByteLen + rootSecretLen

	infoShareX25519   = "nexus/share/x25519/v1"
	infoShareMLKEM768 = "nexus/share/mlkem768/v1"
	infoShareEd25519  = "nexus/share/ed25519/v1"
	infoMetaKey       = "nexus/meta-key/v1"
)

// ErrInvalidShareToken is returned when a share token or share link cannot be parsed.
var ErrInvalidShareToken = errors.New("facade: invalid share token")

// ParsedShareToken holds the decoded local zero-knowledge secrets and optional Coordinator
// delegated share grant fields (ShareID + ShareSecret) extracted from a token string.
type ParsedShareToken struct {
	RawIDHex    string
	RootSecret  []byte
	ShareID     string
	ShareSecret string
}

// IsDelegatedShare reports whether this token carries a revocable Coordinator share grant (nxs1.).
func (p ParsedShareToken) IsDelegatedShare() bool {
	return p.ShareID != "" && p.ShareSecret != ""
}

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

// FormatDelegatedShareToken combines a Coordinator-minted (shareID, shareSecret) with the owner's
// local zero-knowledge secret (rawID || rootSecret) into a single delegated token:
//
//	nxs1.<shareId>.<shareSecret>.<zkPayload>
//
// Only (shareID, shareSecret) ever cross the network to the Coordinator; <zkPayload> stays client-side.
func FormatDelegatedShareToken(shareID, shareSecret, ownerShareToken string) (string, error) {
	shareID = strings.TrimSpace(shareID)
	shareSecret = strings.TrimSpace(shareSecret)
	if shareID == "" || shareSecret == "" ||
		strings.ContainsAny(shareID, ". \t\r\n") ||
		strings.ContainsAny(shareSecret, ". \t\r\n") {
		return "", fmt.Errorf("%w: invalid shareId or shareSecret", ErrInvalidShareToken)
	}
	parsed, err := ParseAnyShareToken(ownerShareToken)
	if err != nil {
		return "", err
	}
	rawIDBytes, err := hex.DecodeString(parsed.RawIDHex)
	if err != nil || len(rawIDBytes) != rawIDByteLen {
		return "", fmt.Errorf("%w: invalid rawID hex", ErrInvalidShareToken)
	}
	payload := make([]byte, sharePayloadLen)
	copy(payload[:rawIDByteLen], rawIDBytes)
	copy(payload[rawIDByteLen:], parsed.RootSecret)
	zkEncoded := base64.RawURLEncoding.EncodeToString(payload)
	return delegatedSharePrefix + shareID + "." + shareSecret + "." + zkEncoded, nil
}

// ParseAnyShareToken decodes either:
//   - a delegated share token ("nxs1.<shareId>.<shareSecret>.<zkPayload>" or "nexus://share/<shareId>.<shareSecret>.<zkPayload>")
//   - an owner zero-knowledge token ("nexus1.<zkPayload>", "nexus://v1/<zkPayload>", or "nexus://<zkPayload>").
func ParseAnyShareToken(token string) (ParsedShareToken, error) {
	s := strings.TrimSpace(token)
	var shareID, shareSecret, encoded string

	switch {
	case strings.HasPrefix(s, delegatedSharePrefix):
		parts := strings.Split(strings.TrimPrefix(s, delegatedSharePrefix), ".")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return ParsedShareToken{}, fmt.Errorf("%w: malformed nxs1 delegated share token", ErrInvalidShareToken)
		}
		shareID, shareSecret, encoded = parts[0], parts[1], parts[2]
	case strings.HasPrefix(s, "nexus://share/"):
		parts := strings.Split(strings.TrimPrefix(s, "nexus://share/"), ".")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return ParsedShareToken{}, fmt.Errorf("%w: malformed nexus://share/ link", ErrInvalidShareToken)
		}
		shareID, shareSecret, encoded = parts[0], parts[1], parts[2]
	case strings.HasPrefix(s, shareTokenPrefix):
		encoded = strings.TrimPrefix(s, shareTokenPrefix)
	case strings.HasPrefix(s, "nexus://v1/"):
		encoded = strings.TrimPrefix(s, "nexus://v1/")
	case strings.HasPrefix(s, "nexus://"):
		encoded = strings.TrimPrefix(s, "nexus://")
	default:
		return ParsedShareToken{}, fmt.Errorf("%w: missing nexus1., nxs1., or nexus:// prefix", ErrInvalidShareToken)
	}

	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return ParsedShareToken{}, fmt.Errorf("%w: base64url decode: %v", ErrInvalidShareToken, err)
	}
	if len(payload) != sharePayloadLen {
		return ParsedShareToken{}, fmt.Errorf("%w: expected %d decoded bytes, got %d", ErrInvalidShareToken, sharePayloadLen, len(payload))
	}

	rawIDHex := hex.EncodeToString(payload[:rawIDByteLen])
	rootSecret := make([]byte, rootSecretLen)
	copy(rootSecret, payload[rawIDByteLen:])
	return ParsedShareToken{
		RawIDHex:    rawIDHex,
		RootSecret:  rootSecret,
		ShareID:     shareID,
		ShareSecret: shareSecret,
	}, nil
}

// ParseShareToken decodes either a compact share token ("nexus1.<payload>", "nxs1.<...>")
// or a share link ("nexus://<payload>" / "nexus://v1/<payload>") into rawIDHex and rootSecret.
func ParseShareToken(token string) (rawIDHex string, rootSecret []byte, err error) {
	parsed, err := ParseAnyShareToken(token)
	if err != nil {
		return "", nil, err
	}
	return parsed.RawIDHex, parsed.RootSecret, nil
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
