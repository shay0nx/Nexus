package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
)

func TestLoggerStructuredJSON(t *testing.T) {
	t.Run("emits required fields with traceId and fileId", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(&buf, "coordinator", slog.LevelDebug)

		traceID := NewTraceID()
		if len(traceID) != 32 {
			t.Fatalf("expected 32 hex char traceId, got %d (%q)", len(traceID), traceID)
		}
		ctx := ContextWithTraceID(context.Background(), traceID)
		ctx = ContextWithFileID(ctx, "file-hash-abc")

		logger.Info(ctx, "chunk stored", "chunkIndex", 3)

		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatalf("failed to unmarshal JSON log: %v\nraw: %s", err, buf.String())
		}

		for _, key := range []string{"timestamp", "level", "message", "traceId", "fileId", "service"} {
			if _, ok := record[key]; !ok {
				t.Errorf("missing expected JSON field %q in %v", key, record)
			}
		}
		if record["level"] != "INFO" {
			t.Errorf("expected level INFO, got %v", record["level"])
		}
		if record["message"] != "chunk stored" {
			t.Errorf("expected message %q, got %v", "chunk stored", record["message"])
		}
		if record["traceId"] != traceID {
			t.Errorf("expected traceId %q, got %v", traceID, record["traceId"])
		}
		if record["fileId"] != "file-hash-abc" {
			t.Errorf("expected fileId %q, got %v", "file-hash-abc", record["fileId"])
		}
		if record["service"] != "coordinator" {
			t.Errorf("expected service %q, got %v", "coordinator", record["service"])
		}
		if record["chunkIndex"] != float64(3) {
			t.Errorf("expected chunkIndex 3, got %v", record["chunkIndex"])
		}
	})

	t.Run("omits fileId when absent and defaults traceId to none", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(&buf, "storagenode", slog.LevelInfo)

		logger.Warn(context.Background(), "node disk high")

		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatalf("failed to unmarshal JSON log: %v", err)
		}

		if record["traceId"] != "none" {
			t.Errorf("expected default traceId %q, got %v", "none", record["traceId"])
		}
		if _, exists := record["fileId"]; exists {
			t.Errorf("expected fileId to be omitted when absent, got %v", record["fileId"])
		}
		if record["level"] != "WARN" {
			t.Errorf("expected level WARN, got %v", record["level"])
		}
	})

	t.Run("With attaches persistent fields", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(&buf, "client", slog.LevelDebug).With("nodeId", "node-1")

		ctx := ContextWithTraceID(context.Background(), "trace-42")
		logger.Debug(ctx, "retrying fetch")

		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatalf("failed to unmarshal JSON log: %v", err)
		}
		if record["nodeId"] != "node-1" {
			t.Errorf("expected nodeId %q, got %v", "node-1", record["nodeId"])
		}
		if record["traceId"] != "trace-42" {
			t.Errorf("expected traceId %q, got %v", "trace-42", record["traceId"])
		}
	})
}
