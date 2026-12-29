package observability

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"
)

// DefaultLogStoreCapacity is the default ring-buffer capacity for in-memory log analytics.
const DefaultLogStoreCapacity = 500

// [SADP: Observability - Structured Logs & Correlation IDs]
// [SADP: SRP - Single Responsibility Principle]
// LogEntry represents a normalized structured log record captured by LogStore
// for real-time Log Analytics filtering by level, failure status, traceId, and search query.
type LogEntry struct {
	Timestamp  time.Time      `json:"timestamp"`
	Level      string         `json:"level"`
	Message    string         `json:"msg"`
	TraceID    string         `json:"traceId"`
	FileID     string         `json:"fileId,omitempty"`
	Status     int            `json:"status,omitempty"`
	LatencyMs  float64        `json:"latencyMs,omitempty"`
	Component  string         `json:"component"`
	Method     string         `json:"method,omitempty"`
	Path       string         `json:"path,omitempty"`
	Attrs      map[string]any `json:"attrs,omitempty"`
	hasLatency bool
}

// LogFilter controls filtering over LogStore.Query.
type LogFilter struct {
	Level      string // "ERROR", "WARN", "INFO", "DEBUG" (case-insensitive; "" or "ALL" = any)
	FailedOnly bool   // true => Level == "ERROR" || Status >= 400
	TraceID    string // case-insensitive substring match on TraceID
	Query      string // case-insensitive substring match across key fields and Attrs
	Limit      int    // optional cap on returned entries (<= 0 means all matching)
}

// LogStats summarizes overall health and latency metrics across the ring buffer.
type LogStats struct {
	Total        int     `json:"total"`
	Errors       int     `json:"errors"`
	ErrorRate    float64 `json:"errorRate"`
	AvgLatencyMs float64 `json:"avgLatencyMs"`
}

// LogQueryResult is returned by LogStore.Query and serialized by GET /api/logs.
type LogQueryResult struct {
	Stats   LogStats   `json:"stats"`
	Entries []LogEntry `json:"entries"`
}

// [SADP: Observability - Structured Logs & Correlation IDs]
// [SADP: SRP - Single Responsibility Principle]
// LogStore is a thread-safe fixed-capacity ring buffer capturing structured JSON log entries
// in memory for Coordinator Log Analytics without external log infrastructure.
type LogStore struct {
	mu    sync.RWMutex
	buf   []LogEntry
	next  int
	count int
}

// NewLogStore creates a ring-buffer LogStore with the given capacity (default 500).
func NewLogStore(capacity int) *LogStore {
	if capacity <= 0 {
		capacity = DefaultLogStoreCapacity
	}
	return &LogStore{
		buf: make([]LogEntry, capacity),
	}
}

// Append writes a LogEntry into the ring buffer, overwriting the oldest entry when full.
func (s *LogStore) Append(e LogEntry) {
	if s == nil {
		return
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	if e.TraceID == "" {
		e.TraceID = "none"
	}
	if len(e.Attrs) > 0 {
		cp := make(map[string]any, len(e.Attrs))
		for k, v := range e.Attrs {
			cp[k] = v
		}
		e.Attrs = cp
	}

	s.mu.Lock()
	s.buf[s.next] = e
	s.next = (s.next + 1) % len(s.buf)
	if s.count < len(s.buf) {
		s.count++
	}
	s.mu.Unlock()
}

// Query returns aggregate ring-buffer stats and filtered log entries in newest-first order.
func (s *LogStore) Query(f LogFilter) LogQueryResult {
	res := LogQueryResult{
		Entries: []LogEntry{},
	}
	if s == nil {
		return res
	}

	s.mu.RLock()
	total := s.count
	if total == 0 {
		s.mu.RUnlock()
		return res
	}
	snapshot := make([]LogEntry, total)
	capLen := len(s.buf)
	// Walk backward from most recently written index for newest-first ordering.
	for i := 0; i < total; i++ {
		idx := (s.next - 1 - i + capLen) % capLen
		snapshot[i] = cloneLogEntry(s.buf[idx])
	}
	s.mu.RUnlock()

	var (
		errCount     int
		latencySum   float64
		latencyCount int
	)
	for _, e := range snapshot {
		if isFailedEntry(e) {
			errCount++
		}
		if e.hasLatency {
			latencySum += e.LatencyMs
			latencyCount++
		}
	}

	res.Stats.Total = total
	res.Stats.Errors = errCount
	if total > 0 {
		res.Stats.ErrorRate = math.Round((float64(errCount)*100.0/float64(total))*100) / 100
	}
	if latencyCount > 0 {
		res.Stats.AvgLatencyMs = math.Round((latencySum/float64(latencyCount))*100) / 100
	}

	wantLevel := strings.ToUpper(strings.TrimSpace(f.Level))
	if wantLevel == "ALL" {
		wantLevel = ""
	}
	wantTrace := strings.ToLower(strings.TrimSpace(f.TraceID))
	wantQuery := strings.ToLower(strings.TrimSpace(f.Query))

	for _, e := range snapshot {
		if wantLevel != "" && !strings.EqualFold(e.Level, wantLevel) {
			continue
		}
		if f.FailedOnly && !isFailedEntry(e) {
			continue
		}
		if wantTrace != "" && !strings.Contains(strings.ToLower(e.TraceID), wantTrace) {
			continue
		}
		if wantQuery != "" && !matchesQuery(e, wantQuery) {
			continue
		}
		res.Entries = append(res.Entries, e)
		if f.Limit > 0 && len(res.Entries) >= f.Limit {
			break
		}
	}
	return res
}

func isFailedEntry(e LogEntry) bool {
	return strings.EqualFold(e.Level, "ERROR") || e.Status >= 400
}

func matchesQuery(e LogEntry, q string) bool {
	if strings.Contains(strings.ToLower(e.Message), q) ||
		strings.Contains(strings.ToLower(e.TraceID), q) ||
		strings.Contains(strings.ToLower(e.FileID), q) ||
		strings.Contains(strings.ToLower(e.Component), q) ||
		strings.Contains(strings.ToLower(e.Method), q) ||
		strings.Contains(strings.ToLower(e.Path), q) ||
		strings.Contains(strings.ToLower(e.Level), q) {
		return true
	}
	for k, v := range e.Attrs {
		if strings.Contains(strings.ToLower(k), q) ||
			strings.Contains(strings.ToLower(fmt.Sprint(v)), q) {
			return true
		}
	}
	return false
}

func cloneLogEntry(e LogEntry) LogEntry {
	if len(e.Attrs) > 0 {
		cp := make(map[string]any, len(e.Attrs))
		for k, v := range e.Attrs {
			cp[k] = v
		}
		e.Attrs = cp
	}
	return e
}

// [SADP: Decorator Pattern]
// storeTapHandler decorates slog.Handler to tee structured log records into
// the thread-safe ring-buffer LogStore while preserving JSON output to the inner handler.
type storeTapHandler struct {
	inner slog.Handler
	store *LogStore
	attrs []slog.Attr
	group string
}

func newStoreTapHandler(inner slog.Handler, store *LogStore) *storeTapHandler {
	return &storeTapHandler{
		inner: inner,
		store: store,
	}
}

func (h *storeTapHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *storeTapHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.store != nil {
		entry := LogEntry{
			Timestamp: r.Time.UTC(),
			Level:     r.Level.String(),
			Message:   r.Message,
			TraceID:   "none",
		}
		if entry.Timestamp.IsZero() {
			entry.Timestamp = time.Now().UTC()
		}

		var serviceFallback string
		var durationFallback float64
		var hasDurationFallback bool

		applyAttr := func(a slog.Attr) {
			a.Value = a.Value.Resolve()
			key := a.Key
			if h.group != "" {
				key = h.group + "." + key
			}
			switch key {
			case "traceId":
				entry.TraceID = a.Value.String()
			case "fileId":
				entry.FileID = a.Value.String()
			case "component":
				entry.Component = a.Value.String()
			case "service":
				serviceFallback = a.Value.String()
			case "status":
				if v, ok := attrAsInt(a.Value); ok {
					entry.Status = v
				}
			case "latencyMs":
				if v, ok := attrAsFloat(a.Value); ok {
					entry.LatencyMs = v
					entry.hasLatency = true
				}
			case "durationMs":
				if v, ok := attrAsFloat(a.Value); ok {
					durationFallback = v
					hasDurationFallback = true
				}
			case "method":
				entry.Method = a.Value.String()
			case "path":
				entry.Path = a.Value.String()
			default:
				if entry.Attrs == nil {
					entry.Attrs = make(map[string]any)
				}
				entry.Attrs[key] = a.Value.Any()
			}
		}

		for _, a := range h.attrs {
			applyAttr(a)
		}
		r.Attrs(func(a slog.Attr) bool {
			applyAttr(a)
			return true
		})

		if entry.Component == "" {
			entry.Component = serviceFallback
		}
		if !entry.hasLatency && hasDurationFallback {
			entry.LatencyMs = durationFallback
			entry.hasLatency = true
		}
		h.store.Append(entry)
	}
	return h.inner.Handle(ctx, r)
}

func (h *storeTapHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	combined = append(combined, h.attrs...)
	combined = append(combined, attrs...)
	return &storeTapHandler{
		inner: h.inner.WithAttrs(attrs),
		store: h.store,
		attrs: combined,
		group: h.group,
	}
}

func (h *storeTapHandler) WithGroup(name string) slog.Handler {
	g := name
	if h.group != "" && name != "" {
		g = h.group + "." + name
	} else if name == "" {
		g = h.group
	}
	return &storeTapHandler{
		inner: h.inner.WithGroup(name),
		store: h.store,
		attrs: h.attrs,
		group: g,
	}
}

func attrAsInt(v slog.Value) (int, bool) {
	switch v.Kind() {
	case slog.KindInt64:
		return int(v.Int64()), true
	case slog.KindUint64:
		return int(v.Uint64()), true
	case slog.KindFloat64:
		return int(v.Float64()), true
	default:
		return 0, false
	}
}

func attrAsFloat(v slog.Value) (float64, bool) {
	switch v.Kind() {
	case slog.KindFloat64:
		return v.Float64(), true
	case slog.KindInt64:
		return float64(v.Int64()), true
	case slog.KindUint64:
		return float64(v.Uint64()), true
	default:
		return 0, false
	}
}
