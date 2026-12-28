package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Algorithm identifies a registered CryptoProvider suite.
type Algorithm string

// AlgHybridPQC is NEXUS's default post-quantum hybrid suite
// (ML-KEM-768 + X25519 + XChaCha20-Poly1305 + Ed25519).
const AlgHybridPQC Algorithm = "hybrid-pqc-v1"

// [SADP: Factory Method & OCP]
// [SADP: SRP - Single Responsibility Principle]
// CryptoProviderFactory encapsulates creation of configured CryptoProvider instances.
// New cryptographic suites can be registered via Register without modifying existing
// factory logic or caller code (Open/Closed Principle).
type CryptoProviderFactory struct {
	ctors map[Algorithm]func() CryptoProvider
}

// NewCryptoProviderFactory returns a factory pre-registered with AlgHybridPQC.
func NewCryptoProviderFactory() *CryptoProviderFactory {
	f := &CryptoProviderFactory{
		ctors: make(map[Algorithm]func() CryptoProvider),
	}
	f.Register(AlgHybridPQC, func() CryptoProvider {
		return &HybridPQCProvider{}
	})
	return f
}

// Register adds or replaces a constructor for alg.
func (f *CryptoProviderFactory) Register(alg Algorithm, ctor func() CryptoProvider) {
	if f.ctors == nil {
		f.ctors = make(map[Algorithm]func() CryptoProvider)
	}
	f.ctors[alg] = ctor
}

// Create instantiates the CryptoProvider registered for alg.
func (f *CryptoProviderFactory) Create(alg Algorithm) (CryptoProvider, error) {
	ctor, ok := f.ctors[alg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
	return ctor(), nil
}

// Default returns the default HybridPQCProvider instance.
func (f *CryptoProviderFactory) Default() CryptoProvider {
	p, err := f.Create(AlgHybridPQC)
	if err != nil {
		return &HybridPQCProvider{}
	}
	return p
}

// HashID computes the lowercase hex SHA-256 digest H(ID) of a raw identifier.
// In NEXUS's zero-knowledge model, the Coordinator and Storage Nodes only ever
// observe H(ID), never the raw client-side identifier.
func HashID(rawID string) string {
	sum := sha256.Sum256([]byte(rawID))
	return hex.EncodeToString(sum[:])
}
