package service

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
)

// [SADP: DIP]
// NodeClient abstracts Coordinator-to-Storage-Node control requests (such as self-healing
// replication) so CoordinatorService can be tested without real HTTP servers.
type NodeClient interface {
	Replicate(ctx context.Context, targetAddress, chunkHash, sourceAddress string) error
}

// [SADP: SRP - Single Responsibility Principle]
// HTTPNodeClient sends replication commands to Storage Nodes over HTTP.
type HTTPNodeClient struct {
	client *http.Client
	token  string
}

var _ NodeClient = (*HTTPNodeClient)(nil)

// NewHTTPNodeClient constructs an HTTPNodeClient with optional Bearer token authentication.
func NewHTTPNodeClient(token string, timeout time.Duration) *HTTPNodeClient {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &HTTPNodeClient{
		client: &http.Client{Timeout: timeout},
		token:  token,
	}
}

// Replicate instructs the Storage Node at targetAddress to pull chunkHash from sourceAddress.
func (c *HTTPNodeClient) Replicate(ctx context.Context, targetAddress, chunkHash, sourceAddress string) error {
	payload, err := json.Marshal(protocol.ReplicateRequest{
		ChunkHash: chunkHash,
		SourceURL: sourceAddress,
	})
	if err != nil {
		return fmt.Errorf("nodeclient: marshal replicate request: %w", err)
	}

	endpoint := strings.TrimRight(targetAddress, "/") + "/replicate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("nodeclient: build replicate request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		req.Header.Set(observability.HeaderTraceID, traceID)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("nodeclient: post %s: %w", endpoint, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("nodeclient: replicate %s on %s returned HTTP %d", chunkHash, targetAddress, resp.StatusCode)
	}
	return nil
}
