package crypto

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const manifestDomain = "NEXUS-MANIFEST-v1\x00"

// ChunkRef describes a single encrypted chunk referenced by a Manifest.
type ChunkRef struct {
	Index uint64 `json:"index"`
	Hash  string `json:"hash"` // 64-char hex SHA-256 of ciphertext
	Size  int64  `json:"size"`
}

// [SADP: SRP - Single Responsibility Principle]
// Manifest is an immutable, Ed25519-signed description of an encrypted file and its chunks.
// All fields are unexported and getters return defensive copies to preserve immutability.
type Manifest struct {
	version       uint32
	fileIDHash    string
	encryptedMeta []byte
	chunks        []ChunkRef
	signerPub     ed25519.PublicKey
	signature     []byte
}

// Version returns the manifest schema version.
func (m *Manifest) Version() uint32 {
	return m.version
}

// FileIDHash returns the SHA-256 hash H(ID) of the logical file identifier.
func (m *Manifest) FileIDHash() string {
	return m.fileIDHash
}

// EncryptedMeta returns a defensive copy of the encrypted file metadata.
func (m *Manifest) EncryptedMeta() []byte {
	cp := make([]byte, len(m.encryptedMeta))
	copy(cp, m.encryptedMeta)
	return cp
}

// Chunks returns a defensive copy of the ordered chunk references.
func (m *Manifest) Chunks() []ChunkRef {
	cp := make([]ChunkRef, len(m.chunks))
	copy(cp, m.chunks)
	return cp
}

// SignerPublicKey returns a defensive copy of the Ed25519 public key embedded in the manifest.
func (m *Manifest) SignerPublicKey() ed25519.PublicKey {
	cp := make(ed25519.PublicKey, len(m.signerPub))
	copy(cp, m.signerPub)
	return cp
}

// Signature returns a defensive copy of the Ed25519 signature bytes.
func (m *Manifest) Signature() []byte {
	cp := make([]byte, len(m.signature))
	copy(cp, m.signature)
	return cp
}

// CanonicalBytes produces a deterministic binary encoding of all manifest fields except the signature.
// Signing canonical binary bytes avoids JSON formatting ambiguity across encoders.
func (m *Manifest) CanonicalBytes() []byte {
	var buf []byte
	buf = append(buf, manifestDomain...)
	buf = binary.BigEndian.AppendUint32(buf, m.version)
	buf = appendLengthPrefixed(buf, []byte(m.fileIDHash))
	buf = appendLengthPrefixed(buf, m.encryptedMeta)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(m.chunks)))
	for _, ch := range m.chunks {
		buf = binary.BigEndian.AppendUint64(buf, ch.Index)
		buf = binary.BigEndian.AppendUint64(buf, uint64(ch.Size))
		buf = appendLengthPrefixed(buf, []byte(ch.Hash))
	}
	buf = appendLengthPrefixed(buf, m.signerPub)
	return buf
}

func appendLengthPrefixed(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	return append(dst, data...)
}

type manifestWire struct {
	Version       uint32     `json:"version"`
	FileIDHash    string     `json:"fileIdHash"`
	EncryptedMeta []byte     `json:"encryptedMeta"`
	Chunks        []ChunkRef `json:"chunks"`
	SignerPub     []byte     `json:"signerPub"`
	Signature     []byte     `json:"signature"`
}

// MarshalJSON encodes the Manifest for transport over HTTP/storage.
func (m *Manifest) MarshalJSON() ([]byte, error) {
	wire := manifestWire{
		Version:       m.version,
		FileIDHash:    m.fileIDHash,
		EncryptedMeta: m.encryptedMeta,
		Chunks:        m.chunks,
		SignerPub:     m.signerPub,
		Signature:     m.signature,
	}
	return json.Marshal(wire)
}

// UnmarshalJSON decodes a wire JSON manifest into m without verifying its signature.
// Callers MUST invoke VerifyManifest before trusting the decoded fields.
func (m *Manifest) UnmarshalJSON(data []byte) error {
	var wire manifestWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	m.version = wire.Version
	m.fileIDHash = wire.FileIDHash
	m.encryptedMeta = wire.EncryptedMeta
	m.chunks = wire.Chunks
	m.signerPub = ed25519.PublicKey(wire.SignerPub)
	m.signature = wire.Signature
	return nil
}

// [SADP: Builder Pattern]
// [SADP: SRP - Single Responsibility Principle]
// ManifestBuilder constructs and validates a Manifest step-by-step via fluent setters
// before signing and returning an immutable Manifest instance.
type ManifestBuilder struct {
	version       uint32
	fileIDHash    string
	encryptedMeta []byte
	chunks        []ChunkRef
}

// NewManifestBuilder creates an empty ManifestBuilder.
func NewManifestBuilder() *ManifestBuilder {
	return &ManifestBuilder{}
}

// SetVersion sets the manifest schema version (must be >= 1).
func (b *ManifestBuilder) SetVersion(v uint32) *ManifestBuilder {
	b.version = v
	return b
}

// SetFileIDHash sets the 64-character lowercase hex SHA-256 file ID hash.
func (b *ManifestBuilder) SetFileIDHash(h string) *ManifestBuilder {
	b.fileIDHash = h
	return b
}

// SetEncryptedMeta sets the encrypted file metadata bytes (defensively copied).
func (b *ManifestBuilder) SetEncryptedMeta(meta []byte) *ManifestBuilder {
	cp := make([]byte, len(meta))
	copy(cp, meta)
	b.encryptedMeta = cp
	return b
}

// AddChunk appends a ChunkRef to the manifest.
func (b *ManifestBuilder) AddChunk(ref ChunkRef) *ManifestBuilder {
	b.chunks = append(b.chunks, ref)
	return b
}

// Build validates all required manifest fields, deep-copies the data into an immutable Manifest,
// and signs CanonicalBytes using signer and priv.
func (b *ManifestBuilder) Build(signer ManifestSigner, priv ed25519.PrivateKey) (*Manifest, error) {
	var errs []error

	if b.version < 1 {
		errs = append(errs, errors.New("version must be >= 1"))
	}
	if !isLowerHexSHA256(b.fileIDHash) {
		errs = append(errs, errors.New("fileIDHash must be 64 lowercase hex characters"))
	}
	if len(b.encryptedMeta) == 0 {
		errs = append(errs, errors.New("encryptedMeta must not be empty"))
	}
	if len(b.chunks) == 0 {
		errs = append(errs, errors.New("at least one chunk is required"))
	}
	for i, ch := range b.chunks {
		if ch.Index != uint64(i) {
			errs = append(errs, fmt.Errorf("chunk %d has out-of-order index %d", i, ch.Index))
		}
		if !isHexSHA256(ch.Hash) {
			errs = append(errs, fmt.Errorf("chunk %d hash must be 64 hex characters", i))
		}
		if ch.Size <= 0 {
			errs = append(errs, fmt.Errorf("chunk %d size must be > 0", i))
		}
	}
	if signer == nil {
		errs = append(errs, errors.New("signer must not be nil"))
	}
	if len(priv) != ed25519.PrivateKeySize {
		errs = append(errs, fmt.Errorf("private key must be %d bytes", ed25519.PrivateKeySize))
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, errors.Join(errs...))
	}

	metaCopy := make([]byte, len(b.encryptedMeta))
	copy(metaCopy, b.encryptedMeta)
	chunksCopy := make([]ChunkRef, len(b.chunks))
	copy(chunksCopy, b.chunks)

	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: failed to derive ed25519 public key", ErrInvalidManifest)
	}
	pubCopy := make(ed25519.PublicKey, len(pub))
	copy(pubCopy, pub)

	m := &Manifest{
		version:       b.version,
		fileIDHash:    b.fileIDHash,
		encryptedMeta: metaCopy,
		chunks:        chunksCopy,
		signerPub:     pubCopy,
	}

	sig, err := signer.Sign(priv, m.CanonicalBytes())
	if err != nil {
		return nil, fmt.Errorf("%w: signing failed: %v", ErrInvalidManifest, err)
	}
	m.signature = sig
	return m, nil
}

// VerifyManifest verifies m's signature over CanonicalBytes using expectedPub (never trusting
// the embedded public key alone). Returns ErrInvalidSignature on any verification failure.
func VerifyManifest(signer ManifestSigner, expectedPub ed25519.PublicKey, m *Manifest) error {
	if signer == nil || m == nil {
		return fmt.Errorf("%w: nil signer or manifest", ErrInvalidSignature)
	}
	return signer.Verify(expectedPub, m.CanonicalBytes(), m.signature)
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
