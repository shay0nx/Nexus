// Package facade provides single-call high-level upload and download pipelines for the NEXUS Client.
//
// [SADP: Facade Pattern]
// UploadFacade and DownloadFacade hide the multi-step zero-knowledge workflow
// (ID hashing, chunking, Hybrid PQC key encapsulation, XChaCha20-Poly1305 STREAM encryption,
// optional PURBS padding, Ed25519 manifest building/verification, Coordinator Control Plane RPCs,
// and direct resilient Data Plane HTTP transfers to/from Storage Nodes) behind one method call each.
package facade

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nexus/internal/client/resilience"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

// DefaultChunkSize is the default plaintext chunk size (256 KiB) for fast demos and streaming.
const DefaultChunkSize = 256 * 1024

var (
	// ErrTamperedData indicates cryptographic verification failed during download.
	ErrTamperedData = errors.New("facade: data integrity or signature verification failed")
	// ErrUploadFailed indicates chunk upload could not reach any assigned Storage Node.
	ErrUploadFailed = errors.New("facade: chunk upload failed")
)

// encryptedMetaEnvelope is stored inside Manifest.EncryptedMeta.
// The Coordinator only sees opaque ciphertext and never observes filenames or keys.
type encryptedMetaEnvelope struct {
	KEMCiphertext  []byte `json:"kemCt"`
	MetaNonce      []byte `json:"metaNonce"`
	MetaCiphertext []byte `json:"metaCt"`
}

// fileMetadataPlain is encrypted with a key derived from the KEM shared secret.
type fileMetadataPlain struct {
	Filename     string `json:"filename"`
	OriginalSize int64  `json:"originalSize"`
	BaseNonce    []byte `json:"baseNonce"`
	Padded       bool   `json:"padded"`
	PadBuckets   []int  `json:"padBuckets,omitempty"`
	CreatedAt    int64  `json:"createdAt"`
}

// UploadConfig configures UploadFacade chunking, padding, and cryptographic suite selection.
type UploadConfig struct {
	ChunkSize      int
	EnablePadding  bool
	PaddingBuckets []int
	Algorithm      nxcrypto.Algorithm
}

// UploadResult summarizes a completed zero-knowledge upload.
type UploadResult struct {
	ShareToken       string
	ShareLink        string
	FileIDHash       string
	OriginalFilename string
	PlaintextBytes   int64
	UploadedBytes    int64
	ChunkCount       int
	Replicas         int
	HealthState      string
	Padded           bool
	TraceID          string
}

// DownloadResult summarizes a completed zero-knowledge download.
type DownloadResult struct {
	OutputPath       string
	OriginalFilename string
	FileIDHash       string
	PlaintextBytes   int64
	ChunkCount       int
	TraceID          string
}

// [SADP: Facade Pattern]
// [SADP: ISP & DIP]
// UploadFacade orchestrates the complete zero-knowledge upload pipeline behind Upload(ctx, filePath).
type UploadFacade struct {
	factory *nxcrypto.CryptoProviderFactory
	coord   UploadCoordinator
	pusher  resilience.ChunkPusher
	logger  *observability.Logger
	cfg     UploadConfig
}

// NewUploadFacade injects the CryptoProviderFactory, UploadCoordinator, ChunkPusher, and Logger.
func NewUploadFacade(
	factory *nxcrypto.CryptoProviderFactory,
	coord UploadCoordinator,
	pusher resilience.ChunkPusher,
	logger *observability.Logger,
	cfg UploadConfig,
) *UploadFacade {
	if factory == nil {
		factory = nxcrypto.NewCryptoProviderFactory()
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = DefaultChunkSize
	}
	if cfg.Algorithm == "" {
		cfg.Algorithm = nxcrypto.AlgHybridPQC
	}
	return &UploadFacade{
		factory: factory,
		coord:   coord,
		pusher:  pusher,
		logger:  logger,
		cfg:     cfg,
	}
}

// Upload reads filePath, encrypts and signs it locally, uploads chunks directly to allocated
// Storage Nodes, commits metadata to the Coordinator, and returns the zero-knowledge share token.
func (f *UploadFacade) Upload(ctx context.Context, filePath string) (*UploadResult, error) {
	traceID := observability.TraceIDFromContext(ctx)
	if traceID == "" {
		traceID = observability.NewTraceID()
		ctx = observability.ContextWithTraceID(ctx, traceID)
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("facade: stat %q: %w", filePath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("facade: %q is not a regular file", filePath)
	}

	plaintext, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("facade: read %q: %w", filePath, err)
	}
	origFilename := filepath.Base(filePath)

	// 1. Generate random raw file ID + root secret and compute zero-knowledge H(ID).
	rawIDHex, rootSecret, shareToken, err := GenerateShareSecrets()
	if err != nil {
		return nil, err
	}
	fileIDHash := nxcrypto.HashID(rawIDHex)
	ctx = observability.ContextWithFileID(ctx, fileIDHash)

	if f.logger != nil {
		f.logger.Info(ctx, "starting zero-knowledge upload",
			"plaintextBytes", len(plaintext),
			"chunkSize", f.cfg.ChunkSize,
			"padded", f.cfg.EnablePadding,
		)
	}

	// 2. Obtain CryptoProvider via Factory Method and derive hybrid PQC + signing keys.
	provider, err := f.factory.Create(f.cfg.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("facade: create crypto provider: %w", err)
	}
	hybridPriv, _, signPriv, err := deriveShareKeys(rootSecret)
	if err != nil {
		return nil, err
	}

	// Encapsulate a fresh symmetric file key using X25519 + ML-KEM-768.
	sharedKey, kemCT, err := provider.Encapsulate(hybridPriv.Public())
	if err != nil {
		return nil, fmt.Errorf("facade: hybrid KEM encapsulate: %w", err)
	}

	// 3. Encrypt chunks with XChaCha20-Poly1305 STREAM (+ optional PURBS PaddingDecorator).
	var streamEnc nxcrypto.StreamEncryptor = provider
	var padBuckets []int
	if f.cfg.EnablePadding {
		if len(f.cfg.PaddingBuckets) > 0 {
			padBuckets = make([]int, len(f.cfg.PaddingBuckets))
			copy(padBuckets, f.cfg.PaddingBuckets)
		} else {
			padBuckets = make([]int, len(nxcrypto.DefaultBuckets))
			copy(padBuckets, nxcrypto.DefaultBuckets)
		}
		streamEnc = nxcrypto.NewPaddingDecorator(provider, padBuckets...)
	}

	baseNonce, encChunks, err := nxcrypto.EncryptStream(streamEnc, sharedKey, plaintext, f.cfg.ChunkSize)
	if err != nil {
		return nil, fmt.Errorf("facade: encrypt stream: %w", err)
	}

	// 4. Encrypt private metadata (original filename, size, STREAM baseNonce, padding config).
	metaPlainJSON, err := json.Marshal(fileMetadataPlain{
		Filename:     origFilename,
		OriginalSize: int64(len(plaintext)),
		BaseNonce:    baseNonce,
		Padded:       f.cfg.EnablePadding,
		PadBuckets:   padBuckets,
		CreatedAt:    time.Now().UTC().Unix(),
	})
	if err != nil {
		return nil, fmt.Errorf("facade: marshal file metadata: %w", err)
	}

	metaKey, err := hkdf.Key(sha256.New, sharedKey, []byte(fileIDHash), infoMetaKey, nxcrypto.KeySize)
	if err != nil {
		return nil, fmt.Errorf("facade: derive metadata key: %w", err)
	}
	metaNonce, err := nxcrypto.NewBaseNonce()
	if err != nil {
		return nil, fmt.Errorf("facade: generate metadata nonce: %w", err)
	}
	metaCT, err := provider.EncryptChunk(metaKey, metaNonce, 0, true, metaPlainJSON)
	if err != nil {
		return nil, fmt.Errorf("facade: encrypt metadata: %w", err)
	}

	envJSON, err := json.Marshal(encryptedMetaEnvelope{
		KEMCiphertext:  kemCT.Bytes(),
		MetaNonce:      metaNonce,
		MetaCiphertext: metaCT,
	})
	if err != nil {
		return nil, fmt.Errorf("facade: marshal encrypted metadata envelope: %w", err)
	}

	// Build and Ed25519-sign the immutable Manifest via ManifestBuilder.
	builder := nxcrypto.NewManifestBuilder().
		SetVersion(1).
		SetFileIDHash(fileIDHash).
		SetEncryptedMeta(envJSON)

	chunkHashes := make([]string, len(encChunks))
	var uploadedBytes int64
	for i, ct := range encChunks {
		h := sha256Hex(ct)
		chunkHashes[i] = h
		uploadedBytes += int64(len(ct))
		builder.AddChunk(nxcrypto.ChunkRef{
			Index: uint64(i),
			Hash:  h,
			Size:  int64(len(ct)),
		})
	}

	manifest, err := builder.Build(provider, signPriv)
	if err != nil {
		return nil, fmt.Errorf("facade: build signed manifest: %w", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("facade: marshal manifest: %w", err)
	}

	// 5. Ask Coordinator for target Storage Node URLs.
	alloc, err := f.coord.Allocate(ctx, protocol.AllocateRequest{
		FileIDHash: fileIDHash,
		ChunkCount: len(encChunks),
	})
	if err != nil {
		return nil, fmt.Errorf("facade: coordinator allocate: %w", err)
	}
	if len(alloc.Chunks) != len(encChunks) {
		return nil, fmt.Errorf("facade: coordinator returned %d chunk placements for %d chunks", len(alloc.Chunks), len(encChunks))
	}

	// 6. Upload encrypted chunks DIRECTLY to Storage Nodes (Data Plane, bypassing Coordinator).
	committed := make([]protocol.CommitChunk, len(encChunks))
	for i, ct := range encChunks {
		placement := alloc.Chunks[i]
		var succeededNodes []string
		var lastErr error

		for _, target := range placement.Targets {
			if err := f.pusher.PutChunk(ctx, target.URL, chunkHashes[i], ct); err != nil {
				lastErr = err
				if f.logger != nil {
					f.logger.Warn(ctx, "chunk replica upload failed",
						"chunkIndex", i,
						"nodeId", target.NodeID,
						"url", target.URL,
						"error", err.Error(),
					)
				}
				continue
			}
			succeededNodes = append(succeededNodes, target.NodeID)
		}

		if len(succeededNodes) == 0 {
			return nil, fmt.Errorf("%w: chunk %d failed on all %d target nodes (last error: %v)", ErrUploadFailed, i, len(placement.Targets), lastErr)
		}
		committed[i] = protocol.CommitChunk{
			Index:   i,
			Hash:    chunkHashes[i],
			NodeIDs: succeededNodes,
		}
	}

	// 7. Commit H(ID), signed manifest, and chunk replica map to Coordinator.
	commitResp, err := f.coord.Commit(ctx, protocol.CommitRequest{
		FileIDHash: fileIDHash,
		Manifest:   manifestJSON,
		Chunks:     committed,
	})
	if err != nil {
		return nil, fmt.Errorf("facade: coordinator commit: %w", err)
	}

	if f.logger != nil {
		f.logger.Info(ctx, "upload complete",
			"chunkCount", len(encChunks),
			"replicas", alloc.Replicas,
			"healthState", commitResp.HealthState,
			"uploadedBytes", uploadedBytes,
		)
	}

	return &UploadResult{
		ShareToken:       shareToken,
		ShareLink:        "nexus://" + strings.TrimPrefix(shareToken, shareTokenPrefix),
		FileIDHash:       fileIDHash,
		OriginalFilename: origFilename,
		PlaintextBytes:   int64(len(plaintext)),
		UploadedBytes:    uploadedBytes,
		ChunkCount:       len(encChunks),
		Replicas:         alloc.Replicas,
		HealthState:      commitResp.HealthState,
		Padded:           f.cfg.EnablePadding,
		TraceID:          traceID,
	}, nil
}

// [SADP: Facade Pattern]
// [SADP: ISP & DIP]
// DownloadFacade orchestrates the complete zero-knowledge download, verification,
// resilient chunk fetching, and decryption pipeline behind Download(ctx, shareID, outputDir).
type DownloadFacade struct {
	factory *nxcrypto.CryptoProviderFactory
	coord   DownloadCoordinator
	fetcher resilience.ChunkFetcher
	logger  *observability.Logger
}

// NewDownloadFacade injects the CryptoProviderFactory, DownloadCoordinator, ChunkFetcher, and Logger.
func NewDownloadFacade(
	factory *nxcrypto.CryptoProviderFactory,
	coord DownloadCoordinator,
	fetcher resilience.ChunkFetcher,
	logger *observability.Logger,
) *DownloadFacade {
	if factory == nil {
		factory = nxcrypto.NewCryptoProviderFactory()
	}
	return &DownloadFacade{
		factory: factory,
		coord:   coord,
		fetcher: fetcher,
		logger:  logger,
	}
}

// Download resolves shareID locally to H(ID), fetches and verifies the signed manifest,
// downloads chunks directly from Storage Nodes using ResilientChunkFetcher (Timeout/Retry/Fallback),
// decrypts the STREAM payload, and writes the recovered file using its decrypted original filename.
func (f *DownloadFacade) Download(ctx context.Context, shareID string, outputDir string) (*DownloadResult, error) {
	traceID := observability.TraceIDFromContext(ctx)
	if traceID == "" {
		traceID = observability.NewTraceID()
		ctx = observability.ContextWithTraceID(ctx, traceID)
	}

	// 1. Parse share token and compute H(ID) locally.
	rawIDHex, rootSecret, err := ParseShareToken(shareID)
	if err != nil {
		return nil, err
	}
	fileIDHash := nxcrypto.HashID(rawIDHex)
	ctx = observability.ContextWithFileID(ctx, fileIDHash)

	hybridPriv, expectedSignPub, _, err := deriveShareKeys(rootSecret)
	if err != nil {
		return nil, err
	}
	provider := f.factory.Default()

	if f.logger != nil {
		f.logger.Info(ctx, "starting zero-knowledge download")
	}

	// 2. Fetch signed manifest and live chunk URLs from Coordinator.
	lookup, err := f.coord.Lookup(ctx, fileIDHash)
	if err != nil {
		return nil, fmt.Errorf("facade: coordinator lookup: %w", err)
	}

	// 3. Unmarshal and verify Ed25519 manifest signature against expectedSignPub derived from share token.
	var manifest nxcrypto.Manifest
	if err := json.Unmarshal(lookup.Manifest, &manifest); err != nil {
		return nil, fmt.Errorf("%w: invalid manifest JSON: %v", ErrTamperedData, err)
	}
	if manifest.FileIDHash() != fileIDHash {
		return nil, fmt.Errorf("%w: manifest fileIdHash mismatch", ErrTamperedData)
	}
	if err := nxcrypto.VerifyManifest(provider, expectedSignPub, &manifest); err != nil {
		return nil, fmt.Errorf("%w: manifest signature rejected: %v", ErrTamperedData, err)
	}

	// Decapsulate file key (X25519 + ML-KEM-768) and decrypt private file metadata.
	var env encryptedMetaEnvelope
	if err := json.Unmarshal(manifest.EncryptedMeta(), &env); err != nil {
		return nil, fmt.Errorf("%w: invalid encrypted metadata envelope: %v", ErrTamperedData, err)
	}
	kemCT, err := nxcrypto.ParseHybridCiphertext(env.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid KEM ciphertext: %v", ErrTamperedData, err)
	}
	sharedKey, err := provider.Decapsulate(hybridPriv, kemCT)
	if err != nil {
		return nil, fmt.Errorf("%w: hybrid KEM decapsulate failed: %v", ErrTamperedData, err)
	}
	metaKey, err := hkdf.Key(sha256.New, sharedKey, []byte(fileIDHash), infoMetaKey, nxcrypto.KeySize)
	if err != nil {
		return nil, fmt.Errorf("facade: derive metadata key: %w", err)
	}
	metaPlainJSON, err := provider.DecryptChunk(metaKey, env.MetaNonce, 0, true, env.MetaCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: metadata decryption failed: %v", ErrTamperedData, err)
	}

	var meta fileMetadataPlain
	if err := json.Unmarshal(metaPlainJSON, &meta); err != nil {
		return nil, fmt.Errorf("%w: invalid decrypted metadata: %v", ErrTamperedData, err)
	}

	// 4. Fetch encrypted chunks directly from Storage Nodes using ResilientChunkFetcher.
	urlsByIndex := make(map[int][]string, len(lookup.Chunks))
	for _, ch := range lookup.Chunks {
		urlsByIndex[ch.Index] = ch.URLs
	}

	signedChunks := manifest.Chunks()
	rawChunks := make([][]byte, len(signedChunks))
	for i, mChunk := range signedChunks {
		urls := urlsByIndex[int(mChunk.Index)]
		if len(urls) == 0 {
			return nil, fmt.Errorf("facade: no live replica URLs available for chunk %d", mChunk.Index)
		}
		ct, usedURL, err := f.fetcher.FetchChunk(ctx, urls, mChunk.Hash)
		if err != nil {
			return nil, fmt.Errorf("facade: fetch chunk %d: %w", mChunk.Index, err)
		}
		if f.logger != nil {
			f.logger.Debug(ctx, "fetched chunk", "chunkIndex", mChunk.Index, "url", usedURL, "bytes", len(ct))
		}
		rawChunks[i] = ct
	}

	// 5. Decrypt & verify STREAM sequential nonces and final-chunk flag (unpadding if PURBS enabled).
	var streamEnc nxcrypto.StreamEncryptor = provider
	if meta.Padded {
		streamEnc = nxcrypto.NewPaddingDecorator(provider, meta.PadBuckets...)
	}

	plaintext, err := nxcrypto.DecryptStream(streamEnc, sharedKey, meta.BaseNonce, rawChunks)
	if err != nil {
		return nil, fmt.Errorf("%w: stream decryption failed: %v", ErrTamperedData, err)
	}
	if int64(len(plaintext)) != meta.OriginalSize {
		return nil, fmt.Errorf("%w: decrypted size %d != manifest metadata size %d", ErrTamperedData, len(plaintext), meta.OriginalSize)
	}

	// 6. Sanitize decrypted filename and write atomically into outputDir.
	safeName := filepath.Base(meta.Filename)
	if safeName == "" || safeName == "." || safeName == ".." || strings.ContainsRune(safeName, os.PathSeparator) {
		return nil, fmt.Errorf("%w: unsafe filename %q in metadata", ErrTamperedData, meta.Filename)
	}
	if outputDir == "" {
		outputDir = "."
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return nil, fmt.Errorf("facade: create output directory %q: %w", outputDir, err)
	}

	outPath := filepath.Join(outputDir, safeName)
	if err := writeFileAtomic(outputDir, outPath, plaintext); err != nil {
		return nil, fmt.Errorf("facade: write output file %q: %w", outPath, err)
	}

	if f.logger != nil {
		f.logger.Info(ctx, "download complete",
			"outputPath", outPath,
			"plaintextBytes", len(plaintext),
			"chunkCount", len(signedChunks),
		)
	}

	return &DownloadResult{
		OutputPath:       outPath,
		OriginalFilename: safeName,
		FileIDHash:       fileIDHash,
		PlaintextBytes:   int64(len(plaintext)),
		ChunkCount:       len(signedChunks),
		TraceID:          traceID,
	}, nil
}

func writeFileAtomic(dir, destPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".nexus-dl-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	keep = true
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
