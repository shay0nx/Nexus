package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func cloneChunks(chunks [][]byte) [][]byte {
	cp := make([][]byte, len(chunks))
	for i, c := range chunks {
		b := make([]byte, len(c))
		copy(b, c)
		cp[i] = b
	}
	return cp
}

func TestStreamRoundTrip(t *testing.T) {
	factory := NewCryptoProviderFactory()
	provider := factory.Default()

	key, err := NewFileKey()
	if err != nil {
		t.Fatalf("NewFileKey: %v", err)
	}

	t.Run("multi-chunk with partial final chunk (10000 bytes, chunkSize 1024)", func(t *testing.T) {
		pt := randomBytes(t, 10_000)
		baseNonce, chunks, err := EncryptStream(provider, key, pt, 1024)
		if err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		if len(chunks) != 10 {
			t.Fatalf("expected 10 chunks, got %d", len(chunks))
		}
		got, err := DecryptStream(provider, key, baseNonce, chunks)
		if err != nil {
			t.Fatalf("DecryptStream: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("decrypted plaintext mismatch")
		}
	})

	t.Run("exact multiple chunk size (4096 bytes, chunkSize 1024)", func(t *testing.T) {
		pt := randomBytes(t, 4096)
		baseNonce, chunks, err := EncryptStream(provider, key, pt, 1024)
		if err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		if len(chunks) != 4 {
			t.Fatalf("expected 4 chunks, got %d", len(chunks))
		}
		got, err := DecryptStream(provider, key, baseNonce, chunks)
		if err != nil {
			t.Fatalf("DecryptStream: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("decrypted plaintext mismatch")
		}
	})

	t.Run("empty plaintext produces single authenticated final chunk", func(t *testing.T) {
		baseNonce, chunks, err := EncryptStream(provider, key, nil, 1024)
		if err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		if len(chunks) != 1 {
			t.Fatalf("expected 1 chunk for empty input, got %d", len(chunks))
		}
		got, err := DecryptStream(provider, key, baseNonce, chunks)
		if err != nil {
			t.Fatalf("DecryptStream: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected empty plaintext, got %d bytes", len(got))
		}
	})
}

func TestStreamTamperingRejected(t *testing.T) {
	provider := NewCryptoProviderFactory().Default()
	key, err := NewFileKey()
	if err != nil {
		t.Fatalf("NewFileKey: %v", err)
	}
	pt := randomBytes(t, 5000)
	baseNonce, origChunks, err := EncryptStream(provider, key, pt, 1024)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	t.Run("reorder chunks (swap 0 and 1)", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		chunks[0], chunks[1] = chunks[1], chunks[0]
		_, err := DecryptStream(provider, key, baseNonce, chunks)
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("duplicate chunk (insert copy of chunk 0 at index 1)", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		dup := append([][]byte{chunks[0], chunks[0]}, chunks[1:]...)
		_, err := DecryptStream(provider, key, baseNonce, dup)
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("truncate final chunk", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		_, err := DecryptStream(provider, key, baseNonce, chunks[:len(chunks)-1])
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("truncate middle chunk", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		withoutMid := append(chunks[:2], chunks[3:]...)
		_, err := DecryptStream(provider, key, baseNonce, withoutMid)
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("extension (append copy of final chunk)", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		lastCopy := make([]byte, len(chunks[len(chunks)-1]))
		copy(lastCopy, chunks[len(chunks)-1])
		extended := append(chunks, lastCopy)
		_, err := DecryptStream(provider, key, baseNonce, extended)
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("bit flip in ciphertext byte", func(t *testing.T) {
		chunks := cloneChunks(origChunks)
		chunks[2][len(chunks[2])/2] ^= 0x01
		_, err := DecryptStream(provider, key, baseNonce, chunks)
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		wrongKey, err := NewFileKey()
		if err != nil {
			t.Fatalf("NewFileKey: %v", err)
		}
		_, err = DecryptStream(provider, wrongKey, baseNonce, cloneChunks(origChunks))
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})

	t.Run("wrong base nonce", func(t *testing.T) {
		wrongNonce, err := NewBaseNonce()
		if err != nil {
			t.Fatalf("NewBaseNonce: %v", err)
		}
		_, err = DecryptStream(provider, key, wrongNonce, cloneChunks(origChunks))
		if !errors.Is(err, ErrChunkAuthFailed) {
			t.Fatalf("expected ErrChunkAuthFailed, got %v", err)
		}
	})
}

func TestManifestBuilderAndVerification(t *testing.T) {
	provider := NewCryptoProviderFactory().Default()
	pub, priv, err := provider.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}

	key, err := NewFileKey()
	if err != nil {
		t.Fatalf("NewFileKey: %v", err)
	}
	_, chunks, err := EncryptStream(provider, key, randomBytes(t, 2500), 1024)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	builder := NewManifestBuilder().
		SetVersion(1).
		SetFileIDHash(HashID("file-123")).
		SetEncryptedMeta([]byte("encrypted-meta-ciphertext"))
	for i, ct := range chunks {
		builder.AddChunk(ChunkRef{
			Index: uint64(i),
			Hash:  sha256Hex(ct),
			Size:  int64(len(ct)),
		})
	}

	m, err := builder.Build(provider, priv)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	t.Run("valid manifest verifies", func(t *testing.T) {
		if err := VerifyManifest(provider, pub, m); err != nil {
			t.Fatalf("VerifyManifest failed on valid manifest: %v", err)
		}
	})

	t.Run("rejects verification with different public key", func(t *testing.T) {
		otherPub, _, err := provider.GenerateSigningKey()
		if err != nil {
			t.Fatalf("GenerateSigningKey: %v", err)
		}
		err = VerifyManifest(provider, otherPub, m)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("rejects flipped signature byte", func(t *testing.T) {
		tampered := *m
		tampered.signature = append([]byte(nil), m.signature...)
		tampered.signature[0] ^= 0xff
		err := VerifyManifest(provider, pub, &tampered)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("rejects tampered manifest field", func(t *testing.T) {
		tampered := *m
		tampered.version = 2
		err := VerifyManifest(provider, pub, &tampered)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for tampered version, got %v", err)
		}

		tamperedChunk := *m
		tamperedChunk.chunks = append([]ChunkRef(nil), m.chunks...)
		tamperedChunk.chunks[0].Hash = strings.Repeat("a", 64)
		err = VerifyManifest(provider, pub, &tamperedChunk)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for tampered chunk hash, got %v", err)
		}
	})

	t.Run("rejects JSON round-trip with modified fileIdHash", func(t *testing.T) {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("json.Unmarshal map: %v", err)
		}
		obj["fileIdHash"] = HashID("file-999")
		modified, err := json.Marshal(obj)
		if err != nil {
			t.Fatalf("json.Marshal modified: %v", err)
		}
		var decoded Manifest
		if err := json.Unmarshal(modified, &decoded); err != nil {
			t.Fatalf("json.Unmarshal decoded: %v", err)
		}
		err = VerifyManifest(provider, pub, &decoded)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature after JSON tampering, got %v", err)
		}
	})

	t.Run("builder validation rejects invalid inputs", func(t *testing.T) {
		validChunk := ChunkRef{Index: 0, Hash: sha256Hex([]byte("x")), Size: 32}

		cases := []struct {
			name string
			b    *ManifestBuilder
		}{
			{
				name: "missing encrypted meta",
				b:    NewManifestBuilder().SetVersion(1).SetFileIDHash(HashID("a")).AddChunk(validChunk),
			},
			{
				name: "bad fileIdHash",
				b:    NewManifestBuilder().SetVersion(1).SetFileIDHash("not-a-sha256").SetEncryptedMeta([]byte("m")).AddChunk(validChunk),
			},
			{
				name: "out-of-order chunk index",
				b:    NewManifestBuilder().SetVersion(1).SetFileIDHash(HashID("a")).SetEncryptedMeta([]byte("m")).AddChunk(ChunkRef{Index: 1, Hash: sha256Hex([]byte("x")), Size: 32}),
			},
			{
				name: "version 0",
				b:    NewManifestBuilder().SetVersion(0).SetFileIDHash(HashID("a")).SetEncryptedMeta([]byte("m")).AddChunk(validChunk),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := tc.b.Build(provider, priv)
				if !errors.Is(err, ErrInvalidManifest) {
					t.Fatalf("expected ErrInvalidManifest, got %v", err)
				}
			})
		}
	})

	t.Run("immutability of Chunks() getter", func(t *testing.T) {
		gotChunks := m.Chunks()
		origHash := gotChunks[0].Hash
		gotChunks[0].Hash = strings.Repeat("0", 64)
		if m.Chunks()[0].Hash != origHash {
			t.Fatalf("mutating returned Chunks() slice altered internal Manifest state")
		}
	})
}

func TestPaddingDecorator(t *testing.T) {
	key, err := NewFileKey()
	if err != nil {
		t.Fatalf("NewFileKey: %v", err)
	}
	baseNonce, err := NewBaseNonce()
	if err != nil {
		t.Fatalf("NewBaseNonce: %v", err)
	}

	t.Run("obscures payload sizes into custom buckets and round-trips", func(t *testing.T) {
		dec := NewPaddingDecorator(&XChaChaStream{}, 64, 256)

		cases := []struct {
			size        int
			wantCTBytes int
		}{
			{size: 1, wantCTBytes: 64 + TagSize},
			{size: 30, wantCTBytes: 64 + TagSize},
			{size: 60, wantCTBytes: 64 + TagSize},
			{size: 100, wantCTBytes: 256 + TagSize},
			{size: 600, wantCTBytes: 768 + TagSize}, // 600+4=604 -> rounds up to 3*256=768
		}

		for _, tc := range cases {
			pt := randomBytes(t, tc.size)
			ct, err := dec.EncryptChunk(key, baseNonce, 0, true, pt)
			if err != nil {
				t.Fatalf("EncryptChunk(size=%d): %v", tc.size, err)
			}
			if len(ct) != tc.wantCTBytes {
				t.Fatalf("size=%d: expected ciphertext length %d, got %d", tc.size, tc.wantCTBytes, len(ct))
			}
			got, err := dec.DecryptChunk(key, baseNonce, 0, true, ct)
			if err != nil {
				t.Fatalf("DecryptChunk(size=%d): %v", tc.size, err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("size=%d: round-trip plaintext mismatch", tc.size)
			}
		}
	})

	t.Run("EncryptStream and DecryptStream work through PaddingDecorator", func(t *testing.T) {
		dec := NewPaddingDecorator(&XChaChaStream{}, 64, 256)
		pt := randomBytes(t, 500)
		nonce, chunks, err := EncryptStream(dec, key, pt, 120)
		if err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}
		got, err := DecryptStream(dec, key, nonce, chunks)
		if err != nil {
			t.Fatalf("DecryptStream: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("stream round-trip through PaddingDecorator mismatch")
		}
	})

	t.Run("Unpad rejects corrupted length prefix", func(t *testing.T) {
		bad := []byte{0xff, 0xff, 0xff, 0xff, 0x01, 0x02}
		_, err := Unpad(bad)
		if !errors.Is(err, ErrInvalidPadding) {
			t.Fatalf("expected ErrInvalidPadding, got %v", err)
		}
		_, err = Unpad([]byte{0x01, 0x02})
		if !errors.Is(err, ErrInvalidPadding) {
			t.Fatalf("expected ErrInvalidPadding for short buffer, got %v", err)
		}
	})

	t.Run("DefaultBuckets pads 10-byte chunk to 1 MiB + TagSize", func(t *testing.T) {
		dec := NewPaddingDecorator(&XChaChaStream{})
		pt := randomBytes(t, 10)
		ct, err := dec.EncryptChunk(key, baseNonce, 0, true, pt)
		if err != nil {
			t.Fatalf("EncryptChunk: %v", err)
		}
		want := (1 << 20) + TagSize
		if len(ct) != want {
			t.Fatalf("expected ciphertext length %d, got %d", want, len(ct))
		}
		got, err := dec.DecryptChunk(key, baseNonce, 0, true, ct)
		if err != nil {
			t.Fatalf("DecryptChunk: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round-trip mismatch with DefaultBuckets")
		}
	})
}

func TestHybridKEM(t *testing.T) {
	kem := HybridKEM{}

	t.Run("encapsulate and decapsulate derive identical 32-byte shared key", func(t *testing.T) {
		pub, priv, err := kem.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		sharedA, ct, err := kem.Encapsulate(pub)
		if err != nil {
			t.Fatalf("Encapsulate: %v", err)
		}
		if len(sharedA) != KeySize {
			t.Fatalf("expected %d-byte shared key, got %d", KeySize, len(sharedA))
		}
		sharedB, err := kem.Decapsulate(priv, ct)
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(sharedA, sharedB) {
			t.Fatalf("encapsulated and decapsulated shared keys differ")
		}
	})

	t.Run("decapsulating with wrong private key yields different key or error", func(t *testing.T) {
		pub, _, err := kem.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		_, otherPriv, err := kem.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair other: %v", err)
		}
		sharedA, ct, err := kem.Encapsulate(pub)
		if err != nil {
			t.Fatalf("Encapsulate: %v", err)
		}
		sharedWrong, err := kem.Decapsulate(otherPriv, ct)
		if err == nil && bytes.Equal(sharedA, sharedWrong) {
			t.Fatalf("wrong private key unexpectedly recovered the same shared key")
		}
	})

	t.Run("public key and ciphertext Bytes/Parse round-trip", func(t *testing.T) {
		pub, priv, err := kem.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		parsedPub, err := ParseHybridPublicKey(pub.Bytes())
		if err != nil {
			t.Fatalf("ParseHybridPublicKey: %v", err)
		}
		sharedA, ct, err := kem.Encapsulate(parsedPub)
		if err != nil {
			t.Fatalf("Encapsulate: %v", err)
		}
		parsedCT, err := ParseHybridCiphertext(ct.Bytes())
		if err != nil {
			t.Fatalf("ParseHybridCiphertext: %v", err)
		}
		sharedB, err := kem.Decapsulate(priv, parsedCT)
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(sharedA, sharedB) {
			t.Fatalf("shared key mismatch after Bytes/Parse round-trip")
		}
	})
}

func TestFactoryAndHashID(t *testing.T) {
	factory := NewCryptoProviderFactory()

	t.Run("unknown algorithm returns ErrUnknownAlgorithm", func(t *testing.T) {
		_, err := factory.Create("does-not-exist")
		if !errors.Is(err, ErrUnknownAlgorithm) {
			t.Fatalf("expected ErrUnknownAlgorithm, got %v", err)
		}
	})

	t.Run("HashID is deterministic 64-char hex and distinct per input", func(t *testing.T) {
		h1 := HashID("secret-file-id")
		h2 := HashID("secret-file-id")
		h3 := HashID("other-file-id")

		if len(h1) != 64 {
			t.Fatalf("expected 64 hex chars, got %d", len(h1))
		}
		if h1 != h2 {
			t.Fatalf("HashID is not deterministic: %q != %q", h1, h2)
		}
		if h1 == h3 {
			t.Fatalf("HashID collided on distinct inputs")
		}
	})
}
