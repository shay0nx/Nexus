// Package registrar manages a Storage Node's startup registration and periodic heartbeats
// to the NEXUS Coordinator.
//
// [SADP: SRP - Single Responsibility Principle]
// Isolates Control Plane registration and heartbeat lifecycle from chunk HTTP serving.
// [SADP: DIP - Dependency Inversion Principle]
// Depends on the narrow store.ChunkStats interface to query free disk space and chunk count.
package registrar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"nexus/internal/observability"
	"nexus/internal/protocol"
	"nexus/internal/storagenode/store"
)

const (
	defaultHeartbeatInterval = 3 * time.Second
	defaultHTTPTimeout       = 5 * time.Second
	initialRegisterBackoff   = 1 * time.Second
	maxRegisterBackoff       = 10 * time.Second
)

// [SADP: SRP - Single Responsibility Principle]
// Registrar registers the Storage Node with the Coordinator and emits periodic heartbeats.
type Registrar struct {
	coordinatorURL string
	nodeID         string
	address        string
	token          string
	stats          store.ChunkStats
	client         *http.Client
	logger         *observability.Logger
	interval       time.Duration
}

// Config configures a Registrar instance.
type Config struct {
	CoordinatorURL string
	NodeID         string
	Address        string
	Token          string
	Interval       time.Duration
	HTTPClient     *http.Client
}

// [SADP: DIP - Dependency Inversion Principle]
// New constructs a Registrar injecting the ChunkStats interface and Logger.
func New(cfg Config, stats store.ChunkStats, logger *observability.Logger) *Registrar {
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultHeartbeatInterval
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &Registrar{
		coordinatorURL: strings.TrimRight(cfg.CoordinatorURL, "/"),
		nodeID:         cfg.NodeID,
		address:        cfg.Address,
		token:          strings.TrimSpace(cfg.Token),
		stats:          stats,
		client:         client,
		logger:         logger,
		interval:       interval,
	}
}

// Run registers with the Coordinator (retrying with exponential backoff) and then sends
// heartbeats every interval until ctx is canceled. If the Coordinator returns 404 on a
// heartbeat, Run re-registers before resuming heartbeats.
func (r *Registrar) Run(ctx context.Context) {
	if !r.registerWithRetry(ctx) {
		return
	}

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			status, err := r.sendHeartbeat(ctx)
			if err != nil {
				if status == http.StatusNotFound {
					if !r.registerWithRetry(ctx) {
						return
					}
				}
			}
		}
	}
}

func (r *Registrar) registerWithRetry(ctx context.Context) bool {
	backoff := initialRegisterBackoff
	for {
		if ctx.Err() != nil {
			return false
		}
		if err := r.registerOnce(ctx); err == nil {
			return true
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxRegisterBackoff {
			backoff = maxRegisterBackoff
		}
	}
}

func (r *Registrar) registerOnce(ctx context.Context) error {
	traceID := observability.NewTraceID()
	reqCtx := observability.ContextWithTraceID(ctx, traceID)

	freeBytes, count := r.readStats(reqCtx)
	payload := protocol.RegisterNodeRequest{
		NodeID:     r.nodeID,
		Address:    r.address,
		FreeBytes:  freeBytes,
		ChunkCount: count,
	}

	status, err := r.postJSON(reqCtx, traceID, r.coordinatorURL+protocol.PathNodesRegister, payload)
	if err != nil {
		if r.logger != nil {
			r.logger.Warn(reqCtx, "coordinator registration failed", "coordinator", r.coordinatorURL, "status", status, "error", err.Error())
		}
		return err
	}
	if r.logger != nil {
		r.logger.Info(reqCtx, "registered with coordinator", "coordinator", r.coordinatorURL, "address", r.address, "freeBytes", freeBytes, "chunkCount", count)
	}
	return nil
}

func (r *Registrar) sendHeartbeat(ctx context.Context) (int, error) {
	traceID := observability.NewTraceID()
	reqCtx := observability.ContextWithTraceID(ctx, traceID)

	freeBytes, count := r.readStats(reqCtx)
	payload := protocol.HeartbeatRequest{
		NodeID:     r.nodeID,
		FreeBytes:  freeBytes,
		ChunkCount: count,
		Timestamp:  time.Now().UTC(),
	}

	status, err := r.postJSON(reqCtx, traceID, r.coordinatorURL+protocol.PathNodesHeartbeat, payload)
	if err != nil {
		if r.logger != nil {
			r.logger.Warn(reqCtx, "coordinator heartbeat failed", "coordinator", r.coordinatorURL, "status", status, "error", err.Error())
		}
		return status, err
	}
	return status, nil
}

func (r *Registrar) readStats(ctx context.Context) (uint64, int) {
	if r.stats == nil {
		return 0, 0
	}
	freeBytes, err := r.stats.FreeBytes()
	if err != nil && r.logger != nil {
		r.logger.Warn(ctx, "failed to read free disk space", "error", err.Error())
	}
	count, err := r.stats.Count()
	if err != nil && r.logger != nil {
		r.logger.Warn(ctx, "failed to read chunk count", "error", err.Error())
	}
	return freeBytes, count
}

func (r *Registrar) postJSON(ctx context.Context, traceID, endpoint string, body any) (int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return 0, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(observability.HeaderTraceID, traceID)
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
