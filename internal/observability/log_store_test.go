package observability

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
)

func TestLogStoreRingBufferAndQuery(t *testing.T) {
	store := NewLogStore(3)
	var buf bytes.Buffer
	logger := NewLoggerWithStore(&buf, "coordinator", slog.LevelDebug, store)

	ctx1 := ContextWithTraceID(context.Background(), "trace-111")
	logger.Info(ctx1, "first entry", "component", "http", "status", 200, "latencyMs", 10.0)

	ctx2 := ContextWithTraceID(context.Background(), "trace-222")
	ctx2 = ContextWithFileID(ctx2, "file-aaa")
	logger.Warn(ctx2, "client not found", "component", "http", "method", "GET", "path", "/files/missing", "status", 404, "latencyMs", 20.0)

	ctx3 := ContextWithTraceID(context.Background(), "trace-333")
	logger.Error(ctx3, "internal failure", "component", "service", "status", 500, "latencyMs", 30.0, "nodeId", "node-9001")

	ctx4 := ContextWithTraceID(context.Background(), "trace-444")
	logger.Info(ctx4, "healthy heartbeat", "component", "http", "status", 200, "latencyMs", 40.0)

	// Capacity is 3, so "first entry" was evicted; newest-first order is trace-444, trace-333, trace-222.
	all := store.Query(LogFilter{})
	if all.Stats.Total != 3 {
		t.Fatalf("expected total=3, got %d", all.Stats.Total)
	}
	if all.Stats.Errors != 2 {
		t.Fatalf("expected errors=2 (404 + ERROR/500), got %d", all.Stats.Errors)
	}
	if all.Stats.ErrorRate != 66.67 {
		t.Fatalf("expected errorRate=66.67, got %v", all.Stats.ErrorRate)
	}
	if all.Stats.AvgLatencyMs != 30.0 {
		t.Fatalf("expected avgLatencyMs=30.0, got %v", all.Stats.AvgLatencyMs)
	}
	if len(all.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(all.Entries))
	}
	if all.Entries[0].TraceID != "trace-444" || all.Entries[2].TraceID != "trace-222" {
		t.Fatalf("expected newest-first order [trace-444..trace-222], got %q..%q", all.Entries[0].TraceID, all.Entries[2].TraceID)
	}

	// FailedOnly should return trace-333 and trace-222 while preserving overall stats.
	failed := store.Query(LogFilter{FailedOnly: true})
	if len(failed.Entries) != 2 {
		t.Fatalf("expected 2 failed entries, got %d", len(failed.Entries))
	}
	if failed.Stats.Total != 3 || failed.Stats.Errors != 2 {
		t.Fatalf("expected stats computed over full buffer, got %+v", failed.Stats)
	}

	// Level filter.
	errsOnly := store.Query(LogFilter{Level: "error"})
	if len(errsOnly.Entries) != 1 || errsOnly.Entries[0].TraceID != "trace-333" {
		t.Fatalf("expected 1 ERROR entry trace-333, got %+v", errsOnly.Entries)
	}

	// TraceID filter.
	byTrace := store.Query(LogFilter{TraceID: "222"})
	if len(byTrace.Entries) != 1 || byTrace.Entries[0].FileID != "file-aaa" {
		t.Fatalf("expected trace-222 with file-aaa, got %+v", byTrace.Entries)
	}

	// Free-text query matches Attrs (node-9001).
	byAttr := store.Query(LogFilter{Query: "node-9001"})
	if len(byAttr.Entries) != 1 || byAttr.Entries[0].TraceID != "trace-333" {
		t.Fatalf("expected query node-9001 to match trace-333, got %+v", byAttr.Entries)
	}
}

func TestLogStoreWithChildLogger(t *testing.T) {
	store := NewLogStore(10)
	var buf bytes.Buffer
	child := NewLoggerWithStore(&buf, "coordinator", slog.LevelInfo, store).With("nodeId", "node-9002")

	child.Info(ContextWithTraceID(context.Background(), "tr-child"), "replicated chunk")

	res := store.Query(LogFilter{Query: "node-9002"})
	if len(res.Entries) != 1 {
		t.Fatalf("expected 1 entry from child logger, got %d", len(res.Entries))
	}
	if res.Entries[0].Component != "coordinator" {
		t.Fatalf("expected fallback component=coordinator, got %q", res.Entries[0].Component)
	}
}
