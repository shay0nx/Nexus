package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// [SADP: SRP - Single Responsibility Principle]
// XChaChaStream implements authenticated chunk encryption and decryption using the STREAM
// construction over XChaCha20-Poly1305.
//
// Security properties of the 24-byte STREAM nonce (baseNonce[15] || index[8] || flag[1]):
//   - Reordering / Swapping: each chunk's sequence index is bound into its AEAD nonce, so
//     decrypting chunk i at position j != i fails Poly1305 authentication.
//   - Duplication: repeating a chunk at a different sequence index changes the expected nonce.
//   - Truncation / Extension: only the final chunk carries flag 0x01 (non-final chunks carry 0x00),
//     so dropping the last chunk or appending extra chunks after it fails authentication.
type XChaChaStream struct{}

// NewBaseNonce generates a fresh 15-byte random STREAM base nonce.
func NewBaseNonce() ([]byte, error) {
	b := make([]byte, BaseNonceSize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("crypto: generate base nonce: %w", err)
	}
	return b, nil
}

// NewFileKey generates a fresh 32-byte random symmetric file encryption key.
func NewFileKey() ([]byte, error) {
	b := make([]byte, KeySize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("crypto: generate file key: %w", err)
	}
	return b, nil
}

func deriveNonce(baseNonce []byte, index uint64, final bool) ([]byte, error) {
	if len(baseNonce) != BaseNonceSize {
		return nil, fmt.Errorf("%w: expected %d-byte base nonce, got %d", ErrInvalidNonce, BaseNonceSize, len(baseNonce))
	}
	nonce := make([]byte, NonceSize)
	copy(nonce[:BaseNonceSize], baseNonce)
	binary.BigEndian.PutUint64(nonce[BaseNonceSize:BaseNonceSize+8], index)
	if final {
		nonce[NonceSize-1] = 0x01
	} else {
		nonce[NonceSize-1] = 0x00
	}
	return nonce, nil
}

// EncryptChunk seals plaintext for the given chunk index and finality flag using XChaCha20-Poly1305.
func (XChaChaStream) EncryptChunk(key, baseNonce []byte, index uint64, final bool, plaintext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKeySize, KeySize, len(key))
	}
	nonce, err := deriveNonce(baseNonce, index, final)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
	}
	return aead.Seal(nil, nonce, plaintext, nil), nil
}

// DecryptChunk authenticates and opens ciphertext for the given chunk index and finality flag.
func (XChaChaStream) DecryptChunk(key, baseNonce []byte, index uint64, final bool, ciphertext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidKeySize, KeySize, len(key))
	}
	nonce, err := deriveNonce(baseNonce, index, final)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeySize, err)
	}
	pt, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: chunk %d", ErrChunkAuthFailed, index)
	}
	return pt, nil
}

// EncryptStream splits plaintext into chunkSize slices and encrypts them sequentially with enc.
// An empty plaintext produces a single empty final chunk so empty files are still authenticated.
func EncryptStream(enc StreamEncryptor, key, plaintext []byte, chunkSize int) ([]byte, [][]byte, error) {
	if enc == nil {
		return nil, nil, fmt.Errorf("crypto: nil StreamEncryptor")
	}
	if chunkSize <= 0 {
		return nil, nil, fmt.Errorf("crypto: chunkSize must be positive, got %d", chunkSize)
	}

	baseNonce, err := NewBaseNonce()
	if err != nil {
		return nil, nil, err
	}

	if len(plaintext) == 0 {
		ct, err := enc.EncryptChunk(key, baseNonce, 0, true, nil)
		if err != nil {
			return nil, nil, err
		}
		return baseNonce, [][]byte{ct}, nil
	}

	numChunks := (len(plaintext) + chunkSize - 1) / chunkSize
	chunks := make([][]byte, 0, numChunks)
	for i := 0; i < numChunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		final := i == numChunks-1
		ct, err := enc.EncryptChunk(key, baseNonce, uint64(i), final, plaintext[start:end])
		if err != nil {
			return nil, nil, err
		}
		chunks = append(chunks, ct)
	}
	return baseNonce, chunks, nil
}

// DecryptStream authenticates and decrypts all chunks in order, verifying sequence indices
// and the final-chunk flag before returning the concatenated plaintext.
func DecryptStream(enc StreamEncryptor, key, baseNonce []byte, chunks [][]byte) ([]byte, error) {
	if enc == nil {
		return nil, fmt.Errorf("crypto: nil StreamEncryptor")
	}
	if len(chunks) == 0 {
		return nil, ErrNoChunks
	}

	var out []byte
	for i, ct := range chunks {
		final := i == len(chunks)-1
		pt, err := enc.DecryptChunk(key, baseNonce, uint64(i), final, ct)
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
	}
	return out, nil
}
