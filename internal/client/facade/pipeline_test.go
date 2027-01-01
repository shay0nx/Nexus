package facade

import (
	"bytes"
	"context"
	"testing"
	"time"

	"nexus/internal/client/resilience"
)

func TestScrubMetadataJPEG(t *testing.T) {
	// Minimal JPEG: SOI + APP1 (EXIF payload) + SOS + scan data + EOI.
	exifPayload := []byte("Exif\x00\x00GPS-LAT-23.81")
	segLen := uint16(len(exifPayload) + 2)
	var jpg bytes.Buffer
	jpg.Write([]byte{0xFF, 0xD8})                         // SOI
	jpg.Write([]byte{0xFF, 0xE1})                         // APP1
	jpg.Write([]byte{byte(segLen >> 8), byte(segLen)})    // length
	jpg.Write(exifPayload)                                // EXIF
	jpg.Write([]byte{0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22}) // SOS + data
	jpg.Write([]byte{0xFF, 0xD9})                         // EOI

	cleaned, stripped, mediaType, scrubbed := ScrubMetadata("photo.jpg", jpg.Bytes())
	if !scrubbed {
		t.Fatalf("expected scrubbed=true for JPEG with APP1 EXIF segment")
	}
	if mediaType != "image/jpeg" {
		t.Fatalf("expected mediaType=image/jpeg, got %q", mediaType)
	}
	if stripped != len(exifPayload)+4 {
		t.Fatalf("expected stripped=%d bytes, got %d", len(exifPayload)+4, stripped)
	}
	if bytes.Contains(cleaned, []byte("GPS-LAT")) {
		t.Fatalf("EXIF GPS payload was not stripped from JPEG")
	}
	if !bytes.HasPrefix(cleaned, []byte{0xFF, 0xD8, 0xFF, 0xDA}) {
		t.Fatalf("unexpected cleaned JPEG bytes: %x", cleaned)
	}
}

func TestUploadInputEmitsAll9StagesAndDownloadMemoryRoundTrip(t *testing.T) {
	tc := startTestCluster(t, "pipe-token")
	coord := NewHTTPCoordinatorClient(tc.coordSrv.URL, 5*time.Second, WithBearerToken(tc.clientToken))
	fetcher := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 2 * time.Second,
		MaxRetries:     1,
		InitialBackoff: 10 * time.Millisecond,
		AuthToken:      tc.clientToken,
	}, nil)

	up := NewUploadFacade(nil, coord, fetcher, nil, UploadConfig{
		ChunkSize:      1024,
		EnablePadding:  true,
		PaddingBuckets: []int{2048, 4096},
	})

	payload := bytes.Repeat([]byte("NEXUS-PIPELINE-DATA-"), 120) // 2400 bytes -> 3 chunks
	var stages []string
	seen := make(map[string]string)

	res, err := up.UploadInput(context.Background(), UploadRequest{
		Filename:  "spec.txt",
		Data:      payload,
		ScrubMeta: true,
		OnProgress: func(ev PipelineEvent) {
			if len(stages) == 0 || stages[len(stages)-1] != ev.Stage {
				stages = append(stages, ev.Stage)
			}
			seen[ev.Stage] = ev.Status
		},
	})
	if err != nil {
		t.Fatalf("UploadInput: %v", err)
	}

	wantOrder := []string{
		StageMetadataScrub,
		StageChunking,
		StagePQCKeygen,
		StageStreamEncrypt,
		StagePURBSPad,
		StageManifestSign,
		StageAllocate,
		StageUploadChunks,
		StageCommit,
	}
	if len(stages) != len(wantOrder) {
		t.Fatalf("got stages %v, want %v", stages, wantOrder)
	}
	for i, want := range wantOrder {
		if stages[i] != want {
			t.Fatalf("stage[%d] = %q, want %q (all=%v)", i, stages[i], want, stages)
		}
	}
	if seen[StagePURBSPad] != "done" {
		t.Fatalf("expected purbs_pad status=done when padding enabled, got %q", seen[StagePURBSPad])
	}
	if seen[StageCommit] != "done" {
		t.Fatalf("expected commit status=done, got %q", seen[StageCommit])
	}

	dl := NewDownloadFacade(nil, coord, fetcher, nil)
	got, err := dl.DownloadMemory(context.Background(), res.ShareToken)
	if err != nil {
		t.Fatalf("DownloadMemory: %v", err)
	}
	if got.OriginalFilename != "spec.txt" || !bytes.Equal(got.Plaintext, payload) {
		t.Fatalf("DownloadMemory mismatch: filename=%q len=%d want len=%d", got.OriginalFilename, len(got.Plaintext), len(payload))
	}
}
