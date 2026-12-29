// Package observability provides structured JSON logging and correlation ID helpers
// shared across the NEXUS Client, Coordinator, and Storage Nodes.
//
// [SADP: Observability - Structured Logs & Correlation IDs]
// Emits machine-parseable JSON logs containing timestamp, level, message, service,
// traceId, and optional fileId so every request can be correlated end-to-end across
// Client -> Coordinator -> Storage Node hops.
package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"time"
)

const (
	// HeaderTraceID carries the correlation trace ID across HTTP boundaries.
	HeaderTraceID = "X-Trace-Id"
	// HeaderFileID carries the logical file identifier for cross-service log correlation.
	HeaderFileID = "X-File-Id"
)

type ctxKey int

const (
	ctxKeyTraceID ctxKey = iota + 1
	ctxKeyFileID
)

// [SADP: SRP - Single Responsibility Principle]
// Logger wraps log/slog solely to enforce NEXUS's structured JSON schema and
// automatic traceId/fileId extraction from context.
type Logger struct {
	base *slog.Logger
}

// NewLogger constructs a structured JSON Logger writing to w with a fixed service field.
func NewLogger(w io.Writer, service string, level slog.Level) *Logger {
	return NewLoggerWithStore(w, service, level, nil)
}

// NewLoggerWithStore constructs a structured JSON Logger writing to w and optionally
// teeing every emitted structured record into an in-memory ring-buffer LogStore.
func NewLoggerWithStore(w io.Writer, service string, level slog.Level, store *LogStore) *Logger {
	var handler slog.Handler = slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) > 0 {
				return a
			}
			switch a.Key {
			case slog.TimeKey:
				a.Key = "timestamp"
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
				}
			case slog.MessageKey:
				a.Key = "message"
			}
			return a
		},
	})
	if store != nil {
		handler = newStoreTapHandler(handler, store)
	}
	return &Logger{
		base: slog.New(handler).With("service", service),
	}
}

// NewTraceID generates a random 128-bit hex-encoded correlation trace ID.
func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is unrecoverable for cryptographic/tracing IDs.
		panic("observability: failed to generate trace ID: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// ContextWithTraceID returns a derived context carrying traceID.
func ContextWithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, ctxKeyTraceID, traceID)
}

// TraceIDFromContext extracts the traceId from ctx, returning "" if absent.
func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKeyTraceID).(string)
	return v
}

// ContextWithFileID returns a derived context carrying fileID.
func ContextWithFileID(ctx context.Context, fileID string) context.Context {
	return context.WithValue(ctx, ctxKeyFileID, fileID)
}

// FileIDFromContext extracts the fileId from ctx, returning "" if absent.
func FileIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKeyFileID).(string)
	return v
}

// With returns a child Logger that includes the given key-value attributes on every log entry.
func (l *Logger) With(args ...any) *Logger {
	return &Logger{base: l.base.With(args...)}
}

// Debug logs a structured JSON record at DEBUG level.
func (l *Logger) Debug(ctx context.Context, msg string, args ...any) {
	l.log(ctx, slog.LevelDebug, msg, args...)
}

// Info logs a structured JSON record at INFO level.
func (l *Logger) Info(ctx context.Context, msg string, args ...any) {
	l.log(ctx, slog.LevelInfo, msg, args...)
}

// Warn logs a structured JSON record at WARN level.
func (l *Logger) Warn(ctx context.Context, msg string, args ...any) {
	l.log(ctx, slog.LevelWarn, msg, args...)
}

// Error logs a structured JSON record at ERROR level.
func (l *Logger) Error(ctx context.Context, msg string, args ...any) {
	l.log(ctx, slog.LevelError, msg, args...)
}

func (l *Logger) log(ctx context.Context, level slog.Level, msg string, args ...any) {
	traceID := TraceIDFromContext(ctx)
	if traceID == "" {
		traceID = "none"
	}

	allArgs := make([]any, 0, len(args)+4)
	allArgs = append(allArgs, "traceId", traceID)
	if fileID := FileIDFromContext(ctx); fileID != "" {
		allArgs = append(allArgs, "fileId", fileID)
	}
	allArgs = append(allArgs, args...)

	l.base.Log(ctx, level, msg, allArgs...)
}
