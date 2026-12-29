package facade

import "time"

// Ordered stage identifiers emitted during UploadFacade.UploadInput for live SSE visualization.
const (
	StageMetadataScrub = "metadata_scrub"
	StageChunking      = "chunking"
	StagePQCKeygen     = "pqc_keygen"
	StageStreamEncrypt = "stream_encrypt"
	StagePURBSPad      = "purbs_pad"
	StageManifestSign  = "manifest_sign"
	StageAllocate      = "allocate"
	StageUploadChunks  = "upload_chunks"
	StageCommit        = "commit"
)

// PipelineEvent describes a real-time stage update emitted by UploadFacade.UploadInput.
type PipelineEvent struct {
	Stage     string         `json:"stage"`
	Status    string         `json:"status"` // "running", "done", "skipped", "error"
	Summary   string         `json:"summary"`
	Detail    map[string]any `json:"detail,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}

// ProgressFunc receives live PipelineEvent updates as UploadFacade executes each cryptographic
// and network stage.
type ProgressFunc func(PipelineEvent)

// UploadRequest supplies an in-memory payload, filename, metadata-scrubbing preference,
// and optional live progress callback to UploadFacade.UploadInput.
type UploadRequest struct {
	Filename   string
	Data       []byte
	ScrubMeta  bool
	OnProgress ProgressFunc
}

// DownloadedPayload holds a cryptographically verified and decrypted file in memory.
type DownloadedPayload struct {
	Plaintext        []byte
	OriginalFilename string
	FileIDHash       string
	PlaintextBytes   int64
	ChunkCount       int
	TraceID          string
}

func emitStage(cb ProgressFunc, stage, status, summary string, detail map[string]any) {
	if cb == nil {
		return
	}
	cb(PipelineEvent{
		Stage:     stage,
		Status:    status,
		Summary:   summary,
		Detail:    detail,
		Timestamp: time.Now().UTC(),
	})
}
