// Package crypto implements NEXUS's zero-knowledge, post-quantum cryptographic layer.
//
// [SADP: ISP & DIP]
// Cryptographic responsibilities are segregated into small, focused interfaces
// (KeyEncapsulator, StreamEncryptor, ManifestSigner) and composed into CryptoProvider.
// Higher-level services and facades depend only on the narrow interface they require
// rather than concrete cryptographic primitives.
package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the symmetric key length in bytes (256-bit XChaCha20-Poly1305).
	KeySize = chacha20poly1305.KeySize
	// NonceSize is the full XChaCha20-Poly1305 nonce length in bytes (24 bytes).
	NonceSize = chacha20poly1305.NonceSizeX
	// BaseNonceSize is the random prefix length in the STREAM 24-byte nonce:
	// 15 bytes baseNonce || 8 bytes uint64 BE chunk index || 1 byte final flag.
	BaseNonceSize = 15
	// TagSize is the Poly1305 authentication tag length in bytes.
	TagSize = chacha20poly1305.Overhead

	x25519PublicKeySize = 32
	hybridKEMInfo       = "nexus/hybrid-kem/v1"
)

// HybridPublicKey pairs an X25519 public key with an ML-KEM-768 encapsulation key.
type HybridPublicKey struct {
	X25519 *ecdh.PublicKey
	MLKEM  *mlkem.EncapsulationKey768
}

// Bytes serializes the hybrid public key as X25519 (32 bytes) || ML-KEM-768 ek (1184 bytes).
func (p *HybridPublicKey) Bytes() []byte {
	if p == nil || p.X25519 == nil || p.MLKEM == nil {
		return nil
	}
	xBytes := p.X25519.Bytes()
	mlBytes := p.MLKEM.Bytes()
	out := make([]byte, 0, len(xBytes)+len(mlBytes))
	out = append(out, xBytes...)
	out = append(out, mlBytes...)
	return out
}

// ParseHybridPublicKey deserializes X25519 (32 bytes) || ML-KEM-768 ek (1184 bytes).
func ParseHybridPublicKey(b []byte) (*HybridPublicKey, error) {
	expectedLen := x25519PublicKeySize + mlkem.EncapsulationKeySize768
	if len(b) != expectedLen {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidPublicKey, expectedLen, len(b))
	}
	xPub, err := ecdh.X25519().NewPublicKey(b[:x25519PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("%w: x25519: %v", ErrInvalidPublicKey, err)
	}
	mlPub, err := mlkem.NewEncapsulationKey768(b[x25519PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("%w: mlkem768: %v", ErrInvalidPublicKey, err)
	}
	return &HybridPublicKey{
		X25519: xPub,
		MLKEM:  mlPub,
	}, nil
}

// HybridPrivateKey pairs an X25519 private key with an ML-KEM-768 decapsulation key.
type HybridPrivateKey struct {
	X25519 *ecdh.PrivateKey
	MLKEM  *mlkem.DecapsulationKey768
}

// Public derives the corresponding HybridPublicKey.
func (k *HybridPrivateKey) Public() *HybridPublicKey {
	if k == nil || k.X25519 == nil || k.MLKEM == nil {
		return nil
	}
	return &HybridPublicKey{
		X25519: k.X25519.PublicKey(),
		MLKEM:  k.MLKEM.EncapsulationKey(),
	}
}

// HybridCiphertext holds the encapsulated X25519 ephemeral public key and ML-KEM-768 ciphertext.
type HybridCiphertext struct {
	EphemeralX25519 []byte
	MLKEM           []byte
}

// Bytes serializes the hybrid ciphertext as EphemeralX25519 (32 bytes) || ML-KEM-768 ct (1088 bytes).
func (c *HybridCiphertext) Bytes() []byte {
	if c == nil {
		return nil
	}
	out := make([]byte, 0, len(c.EphemeralX25519)+len(c.MLKEM))
	out = append(out, c.EphemeralX25519...)
	out = append(out, c.MLKEM...)
	return out
}

// ParseHybridCiphertext deserializes EphemeralX25519 (32 bytes) || ML-KEM-768 ct (1088 bytes).
func ParseHybridCiphertext(b []byte) (*HybridCiphertext, error) {
	expectedLen := x25519PublicKeySize + mlkem.CiphertextSize768
	if len(b) != expectedLen {
		return nil, fmt.Errorf("%w: hybrid ciphertext expected %d bytes, got %d", ErrInvalidKeySize, expectedLen, len(b))
	}
	eph := make([]byte, x25519PublicKeySize)
	copy(eph, b[:x25519PublicKeySize])
	ml := make([]byte, mlkem.CiphertextSize768)
	copy(ml, b[x25519PublicKeySize:])
	return &HybridCiphertext{
		EphemeralX25519: eph,
		MLKEM:           ml,
	}, nil
}

// [SADP: ISP & DIP]
// KeyEncapsulator abstracts hybrid post-quantum key encapsulation (X25519 + ML-KEM-768).
type KeyEncapsulator interface {
	GenerateKeyPair() (*HybridPublicKey, *HybridPrivateKey, error)
	Encapsulate(pub *HybridPublicKey) (sharedKey []byte, ct *HybridCiphertext, err error)
	Decapsulate(priv *HybridPrivateKey, ct *HybridCiphertext) (sharedKey []byte, err error)
}

// [SADP: ISP & DIP]
// StreamEncryptor abstracts authenticated chunk-by-chunk encryption and decryption.
type StreamEncryptor interface {
	EncryptChunk(key, baseNonce []byte, index uint64, final bool, plaintext []byte) ([]byte, error)
	DecryptChunk(key, baseNonce []byte, index uint64, final bool, ciphertext []byte) ([]byte, error)
}

// [SADP: ISP & DIP]
// ManifestSigner abstracts digital signature generation and verification for manifests.
type ManifestSigner interface {
	GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error)
	Sign(priv ed25519.PrivateKey, msg []byte) ([]byte, error)
	Verify(pub ed25519.PublicKey, msg, sig []byte) error
}

// [SADP: ISP & DIP]
// CryptoProvider composes the segregated cryptographic interfaces into a full provider contract.
type CryptoProvider interface {
	KeyEncapsulator
	StreamEncryptor
	ManifestSigner
	Name() string
}

// [SADP: SRP - Single Responsibility Principle]
// HybridKEM performs hybrid post-quantum key encapsulation combining X25519 and ML-KEM-768
// with HKDF-SHA256 transcript binding.
type HybridKEM struct{}

// GenerateKeyPair creates a fresh hybrid X25519 + ML-KEM-768 key pair.
func (HybridKEM) GenerateKeyPair() (*HybridPublicKey, *HybridPrivateKey, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate x25519 key: %w", err)
	}
	mlPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate mlkem768 key: %w", err)
	}
	priv := &HybridPrivateKey{
		X25519: xPriv,
		MLKEM:  mlPriv,
	}
	return priv.Public(), priv, nil
}

// Encapsulate derives a 32-byte hybrid shared secret and ciphertext for pub.
func (HybridKEM) Encapsulate(pub *HybridPublicKey) ([]byte, *HybridCiphertext, error) {
	if pub == nil || pub.X25519 == nil || pub.MLKEM == nil {
		return nil, nil, fmt.Errorf("%w: nil hybrid public key", ErrInvalidPublicKey)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate ephemeral x25519 key: %w", err)
	}
	ssX, err := ephPriv.ECDH(pub.X25519)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: x25519 ecdh: %w", err)
	}
	ssK, ctK := pub.MLKEM.Encapsulate()

	ephPubBytes := ephPriv.PublicKey().Bytes()
	sharedKey, err := deriveHybridSharedKey(ssK, ssX, ephPubBytes, ctK, pub.X25519.Bytes())
	if err != nil {
		return nil, nil, err
	}

	return sharedKey, &HybridCiphertext{
		EphemeralX25519: ephPubBytes,
		MLKEM:           ctK,
	}, nil
}

// Decapsulate recovers the 32-byte hybrid shared secret from ct using priv.
func (HybridKEM) Decapsulate(priv *HybridPrivateKey, ct *HybridCiphertext) ([]byte, error) {
	if priv == nil || priv.X25519 == nil || priv.MLKEM == nil {
		return nil, fmt.Errorf("%w: nil hybrid private key", ErrInvalidKeySize)
	}
	if ct == nil || len(ct.EphemeralX25519) != x25519PublicKeySize || len(ct.MLKEM) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("%w: malformed hybrid ciphertext", ErrInvalidKeySize)
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ct.EphemeralX25519)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral x25519 key: %v", ErrInvalidPublicKey, err)
	}
	ssX, err := priv.X25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("crypto: x25519 ecdh: %w", err)
	}
	ssK, err := priv.MLKEM.Decapsulate(ct.MLKEM)
	if err != nil {
		return nil, fmt.Errorf("crypto: mlkem768 decapsulate: %w", err)
	}

	return deriveHybridSharedKey(ssK, ssX, ct.EphemeralX25519, ct.MLKEM, priv.X25519.PublicKey().Bytes())
}

func deriveHybridSharedKey(ssK, ssX, ephPub, ctK, recipientXPub []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ssK)+len(ssX))
	ikm = append(ikm, ssK...)
	ikm = append(ikm, ssX...)

	// Bind the key derivation to the full KEM transcript (ephemeral pubkey, ML-KEM ciphertext, recipient pubkey).
	salt := make([]byte, 0, len(ephPub)+len(ctK)+len(recipientXPub))
	salt = append(salt, ephPub...)
	salt = append(salt, ctK...)
	salt = append(salt, recipientXPub...)

	sharedKey, err := hkdf.Key(sha256.New, ikm, salt, hybridKEMInfo, KeySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: hkdf derive hybrid shared key: %w", err)
	}
	return sharedKey, nil
}

// [SADP: SRP - Single Responsibility Principle]
// Ed25519Signer handles Ed25519 signing key generation, signing, and verification for manifests.
type Ed25519Signer struct{}

// GenerateSigningKey generates a fresh Ed25519 key pair.
func (Ed25519Signer) GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate ed25519 key: %w", err)
	}
	return pub, priv, nil
}

// Sign signs msg with priv after validating the private key length.
func (Ed25519Signer) Sign(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte ed25519 private key, got %d", ErrInvalidKeySize, ed25519.PrivateKeySize, len(priv))
	}
	return ed25519.Sign(priv, msg), nil
}

// Verify checks that sig is a valid Ed25519 signature over msg under pub.
func (Ed25519Signer) Verify(pub ed25519.PublicKey, msg, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key length %d", ErrInvalidSignature, len(pub))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature length %d", ErrInvalidSignature, len(sig))
	}
	if !ed25519.Verify(pub, msg, sig) {
		return fmt.Errorf("%w: ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}

// [SADP: SRP - Single Responsibility Principle]
// HybridPQCProvider composes NEXUS's default post-quantum cryptographic suite:
// X25519 + ML-KEM-768 KEM, XChaCha20-Poly1305 STREAM encryption, and Ed25519 manifest signing.
type HybridPQCProvider struct {
	HybridKEM
	XChaChaStream
	Ed25519Signer
}

// Name returns the algorithm suite identifier.
func (HybridPQCProvider) Name() string {
	return string(AlgHybridPQC)
}

var (
	_ KeyEncapsulator = (*HybridKEM)(nil)
	_ StreamEncryptor = (*XChaChaStream)(nil)
	_ ManifestSigner  = (*Ed25519Signer)(nil)
	_ CryptoProvider  = (*HybridPQCProvider)(nil)
)
