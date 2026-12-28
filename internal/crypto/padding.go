package crypto

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// DefaultBuckets defines the default PURBS fixed-size padding buckets (1 MiB and 5 MiB).
var DefaultBuckets = []int{1 << 20, 5 << 20}

const paddingHeaderSize = 4

// [SADP: Decorator Pattern - Stackable PURBS Padding]
// [SADP: SRP - Single Responsibility Principle]
// PaddingDecorator wraps any StreamEncryptor to pad plaintext chunks into fixed-size PURBS
// buckets BEFORE AEAD encryption and unpad them after decryption. Padding before AEAD ensures
// the padding bytes and length prefix are integrity-protected by Poly1305 while obscuring true
// payload sizes (ciphertext size is always bucketSize + TagSize).
type PaddingDecorator struct {
	inner   StreamEncryptor
	buckets []int
}

var _ StreamEncryptor = (*PaddingDecorator)(nil)

// NewPaddingDecorator wraps inner with PURBS fixed-size bucket padding.
// If no buckets are provided, DefaultBuckets (1 MiB, 5 MiB) is used.
func NewPaddingDecorator(inner StreamEncryptor, buckets ...int) *PaddingDecorator {
	src := buckets
	if len(src) == 0 {
		src = DefaultBuckets
	}
	sorted := make([]int, len(src))
	copy(sorted, src)
	sort.Ints(sorted)
	return &PaddingDecorator{
		inner:   inner,
		buckets: sorted,
	}
}

// Pad encodes data as (uint32 BE length || data || zero-fill) sized to the smallest bucket
// >= len(data)+4. If len(data)+4 exceeds the largest bucket, it rounds up to a multiple of
// the largest bucket.
func Pad(data []byte, buckets []int) []byte {
	src := buckets
	if len(src) == 0 {
		src = DefaultBuckets
	}
	sorted := make([]int, len(src))
	copy(sorted, src)
	sort.Ints(sorted)

	needed := len(data) + paddingHeaderSize
	target := 0
	for _, b := range sorted {
		if b >= needed {
			target = b
			break
		}
	}
	if target == 0 {
		largest := sorted[len(sorted)-1]
		if largest < paddingHeaderSize {
			target = needed
		} else {
			mult := (needed + largest - 1) / largest
			target = mult * largest
		}
	}

	padded := make([]byte, target)
	binary.BigEndian.PutUint32(padded[:paddingHeaderSize], uint32(len(data)))
	copy(padded[paddingHeaderSize:], data)
	return padded
}

// Unpad recovers the original payload from a PURBS-padded buffer.
func Unpad(padded []byte) ([]byte, error) {
	if len(padded) < paddingHeaderSize {
		return nil, fmt.Errorf("%w: buffer too short (%d bytes)", ErrInvalidPadding, len(padded))
	}
	declaredLen := int(binary.BigEndian.Uint32(padded[:paddingHeaderSize]))
	if declaredLen < 0 || declaredLen > len(padded)-paddingHeaderSize {
		return nil, fmt.Errorf("%w: declared length %d exceeds payload capacity %d", ErrInvalidPadding, declaredLen, len(padded)-paddingHeaderSize)
	}
	out := make([]byte, declaredLen)
	copy(out, padded[paddingHeaderSize:paddingHeaderSize+declaredLen])
	return out, nil
}

// EncryptChunk pads plaintext to the next PURBS bucket size and delegates encryption to inner.
func (d *PaddingDecorator) EncryptChunk(key, baseNonce []byte, index uint64, final bool, plaintext []byte) ([]byte, error) {
	if d.inner == nil {
		return nil, fmt.Errorf("crypto: PaddingDecorator has nil inner StreamEncryptor")
	}
	padded := Pad(plaintext, d.buckets)
	return d.inner.EncryptChunk(key, baseNonce, index, final, padded)
}

// DecryptChunk delegates decryption to inner and removes PURBS padding from the recovered plaintext.
func (d *PaddingDecorator) DecryptChunk(key, baseNonce []byte, index uint64, final bool, ciphertext []byte) ([]byte, error) {
	if d.inner == nil {
		return nil, fmt.Errorf("crypto: PaddingDecorator has nil inner StreamEncryptor")
	}
	padded, err := d.inner.DecryptChunk(key, baseNonce, index, final, ciphertext)
	if err != nil {
		return nil, err
	}
	return Unpad(padded)
}
