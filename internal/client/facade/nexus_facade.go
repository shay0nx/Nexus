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
	return f.UploadInput(ctx, UploadRequest{
		Filename:  filepath.Base(filePath),
		Data:      plaintext,
		ScrubMeta: false,
	})
}

// UploadInput runs the full zero-knowledge upload pipeline over an in-memory payload,
// invoking req.OnProgress at each of the 9 security and transport stages when provided.
func (f *UploadFacade) UploadInput(ctx context.Context, req UploadRequest) (*UploadResult, error) {
	traceID := observability.TraceIDFromContext(ctx)
	if traceID == "" {
		traceID = observability.NewTraceID()
		ctx = observability.ContextWithTraceID(ctx, traceID)
	}

	origFilename := filepath.Base(strings.TrimSpace(req.Filename))
	if origFilename == "" || origFilename == "." || origFilename == ".." {
		origFilename = "upload.bin"
	}
	plaintext := req.Data
	cb := req.OnProgress

	// Stage 1: metadata_scrub (EXIF/PNG metadata stripped locally or skipped).
	if req.ScrubMeta {
		cleaned, stripped, mediaType, scrubbed := ScrubMetadata(origFilename, plaintext)
		plaintext = cleaned
		if scrubbed {
			emitStage(cb, StageMetadataScrub, "done",
				fmt.Sprintf("Stripped %d B of %s metadata locally before encryption", stripped, mediaType),
				map[string]any{
					"mediaType":     mediaType,
					"strippedBytes": stripped,
					"finalBytes":    len(plaintext),
				})
		} else {
			emitStage(cb, StageMetadataScrub, "skipped",
				fmt.Sprintf("No removable EXIF/image metadata detected (%s)", mediaType),
				map[string]any{
					"mediaType":     mediaType,
					"strippedBytes": 0,
					"finalBytes":    len(plaintext),
				})
		}
	} else {
		emitStage(cb, StageMetadataScrub, "skipped",
			"Metadata scrubbing disabled for raw CLI transfer",
			map[string]any{
				"strippedBytes": 0,
				"finalBytes":    len(plaintext),
			})
	}

	// Stage 2: chunking (compute chunk count and plaintext chunk sizes).
	chunkSizes := computePlainChunkSizes(len(plaintext), f.cfg.ChunkSize)
	emitStage(cb, StageChunking, "done",
		fmt.Sprintf("Prepared %d chunk(s) at %d KiB max chunk size (%d B total)", len(chunkSizes), f.cfg.ChunkSize/1024, len(plaintext)),
		map[string]any{
			"chunkCount":     len(chunkSizes),
			"chunkSizeBytes": f.cfg.ChunkSize,
			"chunkSizes":     chunkSizes,
			"plaintextBytes": len(plaintext),
		})

	// Stage 3: pqc_keygen — Generate random raw ID, H(ID), and Hybrid ML-KEM-768 + X25519 key encapsulation.
	rawIDHex, rootSecret, shareToken, err := GenerateShareSecrets()
	if err != nil {
		emitStage(cb, StagePQCKeygen, "error", err.Error(), nil)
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

	provider, err := f.factory.Create(f.cfg.Algorithm)
	if err != nil {
		emitStage(cb, StagePQCKeygen, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: create crypto provider: %w", err)
	}
	hybridPriv, signPub, signPriv, err := deriveShareKeys(rootSecret)
	if err != nil {
		emitStage(cb, StagePQCKeygen, "error", err.Error(), nil)
		return nil, err
	}

	sharedKey, kemCT, err := provider.Encapsulate(hybridPriv.Public())
	if err != nil {
		emitStage(cb, StagePQCKeygen, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: hybrid KEM encapsulate: %w", err)
	}
	keyFingerprint := sha256Hex(sharedKey)[:16]
	emitStage(cb, StagePQCKeygen, "done",
		fmt.Sprintf("Hybrid ML-KEM-768 + X25519 encapsulated (key fp %s)", keyFingerprint),
		map[string]any{
			"algorithm":      string(f.cfg.Algorithm),
			"keyFingerprint": keyFingerprint,
			"kemCipherBytes": len(kemCT.Bytes()),
			"fileIdHash":     fileIDHash[:16] + "...",
		})

	// Stage 4 & 5: stream_encrypt (XChaCha20-Poly1305 STREAM) + purbs_pad (optional PURBS bucket padding).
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
		emitStage(cb, StageStreamEncrypt, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: encrypt stream: %w", err)
	}

	emitStage(cb, StageStreamEncrypt, "done",
		fmt.Sprintf("Encrypted %d chunk(s) with XChaCha20-Poly1305 STREAM (final flag 0x01 on chunk #%d)", len(encChunks), len(encChunks)-1),
		map[string]any{
			"cipher":       "XChaCha20-Poly1305 STREAM",
			"baseNonceHex": hex.EncodeToString(baseNonce),
			"chunkCount":   len(encChunks),
			"finalFlag":    "0x01",
			"nonFinalFlag": "0x00",
		})

	var uploadedBytes int64
	chunkCipherSizes := make([]int, len(encChunks))
	for i, ct := range encChunks {
		chunkCipherSizes[i] = len(ct)
		uploadedBytes += int64(len(ct))
	}

	if f.cfg.EnablePadding {
		emitStage(cb, StagePURBSPad, "done",
			fmt.Sprintf("PURBS fixed-size bucket padding applied: %d B -> %d B ciphertext", len(plaintext), uploadedBytes),
			map[string]any{
				"rawBytes":      len(plaintext),
				"paddedBytes":   uploadedBytes,
				"bucketsBytes":  padBuckets,
				"encryptedSize": chunkCipherSizes,
			})
	} else {
		emitStage(cb, StagePURBSPad, "skipped",
			"PURBS fixed-size bucket padding not enabled",
			map[string]any{
				"rawBytes":    len(plaintext),
				"paddedBytes": uploadedBytes,
			})
	}

	// Stage 6: manifest_sign — Encrypt private metadata & build/sign immutable Ed25519 Manifest.
	metaPlainJSON, err := json.Marshal(fileMetadataPlain{
		Filename:     origFilename,
		OriginalSize: int64(len(plaintext)),
		BaseNonce:    baseNonce,
		Padded:       f.cfg.EnablePadding,
		PadBuckets:   padBuckets,
		CreatedAt:    time.Now().UTC().Unix(),
	})
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: marshal file metadata: %w", err)
	}

	metaKey, err := hkdf.Key(sha256.New, sharedKey, []byte(fileIDHash), infoMetaKey, nxcrypto.KeySize)
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: derive metadata key: %w", err)
	}
	metaNonce, err := nxcrypto.NewBaseNonce()
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: generate metadata nonce: %w", err)
	}
	metaCT, err := provider.EncryptChunk(metaKey, metaNonce, 0, true, metaPlainJSON)
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: encrypt metadata: %w", err)
	}

	envJSON, err := json.Marshal(encryptedMetaEnvelope{
		KEMCiphertext:  kemCT.Bytes(),
		MetaNonce:      metaNonce,
		MetaCiphertext: metaCT,
	})
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: marshal encrypted metadata envelope: %w", err)
	}

	builder := nxcrypto.NewManifestBuilder().
		SetVersion(1).
		SetFileIDHash(fileIDHash).
		SetEncryptedMeta(envJSON)

	chunkHashes := make([]string, len(encChunks))
	for i, ct := range encChunks {
		h := sha256Hex(ct)
		chunkHashes[i] = h
		builder.AddChunk(nxcrypto.ChunkRef{
			Index: uint64(i),
			Hash:  h,
			Size:  int64(len(ct)),
		})
	}

	manifest, err := builder.Build(provider, signPriv)
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: build signed manifest: %w", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		emitStage(cb, StageManifestSign, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: marshal manifest: %w", err)
	}
	sigFP := sha256Hex(manifest.Signature())[:16]
	pubFP := sha256Hex(signPub)[:16]
	emitStage(cb, StageManifestSign, "done",
		fmt.Sprintf("Manifest signed with Ed25519 (sig fp %s, pub fp %s)", sigFP, pubFP),
		map[string]any{
			"signatureFingerprint": sigFP,
			"signerPubFingerprint": pubFP,
			"chunkCount":           len(encChunks),
		})

	// Stage 7: allocate — Ask Coordinator for target Storage Node URLs.
	alloc, err := f.coord.Allocate(ctx, protocol.AllocateRequest{
		FileIDHash: fileIDHash,
		ChunkCount: len(encChunks),
	})
	if err != nil {
		emitStage(cb, StageAllocate, "error", err.Error(), nil)
		return nil, fmt.Errorf("facade: coordinator allocate: %w", err)
	}
	if len(alloc.Chunks) != len(encChunks) {
		err := fmt.Errorf("facade: coordinator returned %d chunk placements for %d chunks", len(alloc.Chunks), len(encChunks))
		emitStage(cb, StageAllocate, "error", err.Error(), nil)
		return nil, err
	}

	assignedNodeSet := make(map[string]struct{})
	assignedNodes := make([]string, 0)
	for _, p := range alloc.Chunks {
		for _, t := range p.Targets {
			if _, seen := assignedNodeSet[t.NodeID]; !seen {
				assignedNodeSet[t.NodeID] = struct{}{}
				assignedNodes = append(assignedNodes, t.NodeID)
			}
		}
	}
	emitStage(cb, StageAllocate, "done",
		fmt.Sprintf("Coordinator allocated %d replica(s)/chunk across %v", alloc.Replicas, assignedNodes),
		map[string]any{
			"replicas":      alloc.Replicas,
			"assignedNodes": assignedNodes,
		})

	// Stage 8: upload_chunks — Upload encrypted chunks DIRECTLY to Storage Nodes (Data Plane).
	committed := make([]protocol.CommitChunk, len(encChunks))
	transfers := make([]map[string]any, 0, len(encChunks)*alloc.Replicas)
	for i, ct := range encChunks {
		placement := alloc.Chunks[i]
		var succeededNodes []string
		var lastErr error

		for _, target := range placement.Targets {
			if err := f.pusher.PutChunk(ctx, target.URL, chunkHashes[i], ct); err != nil {
				lastErr = err
				transfers = append(transfers, map[string]any{
					"chunkIndex": i,
					"nodeId":     target.NodeID,
					"url":        target.URL,
					"bytes":      len(ct),
					"status":     "failed",
				})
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
			transfers = append(transfers, map[string]any{
				"chunkIndex": i,
				"nodeId":     target.NodeID,
				"url":        target.URL,
				"bytes":      len(ct),
				"status":     "ok",
			})
			emitStage(cb, StageUploadChunks, "running",
				fmt.Sprintf("PUT chunk #%d (%s...) -> %s (%d B) OK", i, chunkHashes[i][:12], target.NodeID, len(ct)),
				map[string]any{
					"chunkIndex": i,
					"chunkHash":  chunkHashes[i][:16] + "...",
					"nodeId":     target.NodeID,
					"bytes":      len(ct),
				})
		}

		if len(succeededNodes) == 0 {
			err := fmt.Errorf("%w: chunk %d failed on all %d target nodes (last error: %v)", ErrUploadFailed, i, len(placement.Targets), lastErr)
			emitStage(cb, StageUploadChunks, "error", err.Error(), nil)
			return nil, err
		}
		committed[i] = protocol.CommitChunk{
			Index:   i,
			Hash:    chunkHashes[i],
			NodeIDs: succeededNodes,
		}
	}
	emitStage(cb, StageUploadChunks, "done",
		fmt.Sprintf("Uploaded %d encrypted chunk(s) directly to Storage Nodes (%d total replica writes)", len(encChunks), len(transfers)),
		map[string]any{
			"uploadedBytes": uploadedBytes,
			"transfers":     transfers,
		})

	// Stage 9: commit — Commit blinded H(ID), signed manifest, and chunk replica map to Coordinator.
	commitResp, err := f.coord.Commit(ctx, protocol.CommitRequest{
		FileIDHash: fileIDHash,
		Manifest:   manifestJSON,
		Chunks:     committed,
	})
	if err != nil {
		emitStage(cb, StageCommit, "error", err.Error(), nil)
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

	emitStage(cb, StageCommit, "done",
		fmt.Sprintf("Committed blinded H(ID) %s... (%s); zero-knowledge Share Token ready", fileIDHash[:16], commitResp.HealthState),
		map[string]any{
			"fileIdHash":  fileIDHash,
			"healthState": commitResp.HealthState,
			"shareToken":  shareToken,
			"traceId":     traceID,
		})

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

func computePlainChunkSizes(total, chunkSize int) []int {
	if total == 0 {
		return []int{0}
	}
	n := (total + chunkSize - 1) / chunkSize
	sizes := make([]int, 0, n)
	rem := total
	for rem > 0 {
		if rem > chunkSize {
			sizes = append(sizes, chunkSize)
			rem -= chunkSize
		} else {
			sizes = append(sizes, rem)
			rem = 0
		}
	}
	return sizes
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

// DownloadMemory resolves shareID locally to H(ID), fetches and verifies the signed manifest,
// downloads chunks directly from Storage Nodes using ResilientChunkFetcher, decrypts & verifies
// STREAM sequential nonces and final-chunk flag, and returns the verified plaintext in memory.
func (f *DownloadFacade) DownloadMemory(ctx context.Context, shareID string) (*DownloadedPayload, error) {
	traceID := observability.TraceIDFromContext(ctx)
	if traceID == "" {
		traceID = observability.NewTraceID()
		ctx = observability.ContextWithTraceID(ctx, traceID)
	}

	// 1. Parse owner or delegated share token and compute H(ID) locally.
	parsed, err := ParseAnyShareToken(shareID)
	if err != nil {
		return nil, err
	}
	fileIDHash := nxcrypto.HashID(parsed.RawIDHex)
	ctx = observability.ContextWithFileID(ctx, fileIDHash)

	hybridPriv, expectedSignPub, _, err := deriveShareKeys(parsed.RootSecret)
	if err != nil {
		return nil, err
	}
	provider := f.factory.Default()

	if f.logger != nil {
		f.logger.Info(ctx, "starting zero-knowledge download", "delegatedShare", parsed.IsDelegatedShare())
	}

	// 2. Fetch signed manifest and live chunk URLs from Coordinator.
	var lookup protocol.FileLookupResponse
	if parsed.IsDelegatedShare() {
		sc, ok := f.coord.(SharedDownloadCoordinator)
		if !ok {
			return nil, fmt.Errorf("facade: coordinator client does not support delegated share lookups")
		}
		lookup, err = sc.LookupShared(ctx, parsed.ShareID, parsed.ShareSecret)
		if err != nil {
			return nil, fmt.Errorf("facade: coordinator shared lookup: %w", err)
		}
	} else {
		lookup, err = f.coord.Lookup(ctx, fileIDHash)
		if err != nil {
			return nil, fmt.Errorf("facade: coordinator lookup: %w", err)
		}
	}
	if lookup.ChunkReadToken != "" {
		ctx = resilience.ContextWithBearerToken(ctx, lookup.ChunkReadToken)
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
			if f.logger != nil {
				f.logger.Warn(ctx, "no live replica URLs returned for chunk",
					"fileIdHash", fileIDHash,
					"chunkIndex", mChunk.Index,
					"chunkHash", mChunk.Hash,
					"manifestChunks", len(signedChunks),
					"lookupChunks", len(lookup.Chunks),
					"healthState", lookup.HealthState,
					"targetReplicas", lookup.TargetReplicas,
				)
			}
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

	safeName := filepath.Base(meta.Filename)
	if safeName == "" || safeName == "." || safeName == ".." || strings.ContainsRune(safeName, os.PathSeparator) {
		return nil, fmt.Errorf("%w: unsafe filename %q in metadata", ErrTamperedData, meta.Filename)
	}

	return &DownloadedPayload{
		Plaintext:        plaintext,
		OriginalFilename: safeName,
		FileIDHash:       fileIDHash,
		PlaintextBytes:   int64(len(plaintext)),
		ChunkCount:       len(signedChunks),
		TraceID:          traceID,
	}, nil
}

// Download resolves shareID locally to H(ID), verifies and decrypts the file via DownloadMemory,
// and writes the recovered file atomically into outputDir using its decrypted original filename.
func (f *DownloadFacade) Download(ctx context.Context, shareID string, outputDir string) (*DownloadResult, error) {
	payload, err := f.DownloadMemory(ctx, shareID)
	if err != nil {
		return nil, err
	}

	if outputDir == "" {
		outputDir = "."
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return nil, fmt.Errorf("facade: create output directory %q: %w", outputDir, err)
	}

	outPath := filepath.Join(outputDir, payload.OriginalFilename)
	if err := writeFileAtomic(outputDir, outPath, payload.Plaintext); err != nil {
		return nil, fmt.Errorf("facade: write output file %q: %w", outPath, err)
	}

	if f.logger != nil {
		f.logger.Info(observability.ContextWithFileID(observability.ContextWithTraceID(ctx, payload.TraceID), payload.FileIDHash),
			"download complete",
			"outputPath", outPath,
			"plaintextBytes", len(payload.Plaintext),
			"chunkCount", payload.ChunkCount,
		)
	}

	return &DownloadResult{
		OutputPath:       outPath,
		OriginalFilename: payload.OriginalFilename,
		FileIDHash:       payload.FileIDHash,
		PlaintextBytes:   payload.PlaintextBytes,
		ChunkCount:       payload.ChunkCount,
		TraceID:          payload.TraceID,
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
