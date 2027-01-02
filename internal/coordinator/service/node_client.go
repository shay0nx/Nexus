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

// [SADP: ISP & DIP]
// NodeGCClient is optionally implemented by NodeClients that can trigger orphan chunk GC on Storage Nodes.
type NodeGCClient interface {
	SweepGC(ctx context.Context, targetAddress string, activeHashes []string, minAge time.Duration) (protocol.GCSweepResponse, error)
}

// [SADP: ISP & DIP]
// NodeMaintenanceClient is optionally implemented by NodeClients that verify SHA-256 chunk integrity
// on returning Storage Nodes and delete trimmed excess replicas during rebalancing.
type NodeMaintenanceClient interface {
	VerifyChunks(ctx context.Context, targetAddress string, chunkHashes []string) (protocol.VerifyChunksResponse, error)
	DeleteChunk(ctx context.Context, targetAddress, chunkHash string) error
}

// [SADP: SRP - Single Responsibility Principle]
// HTTPNodeClient sends replication, GC, verification, and rebalance commands to Storage Nodes over HTTP.
type HTTPNodeClient struct {
	client *http.Client
	token  string
}

var (
	_ NodeClient            = (*HTTPNodeClient)(nil)
	_ NodeGCClient          = (*HTTPNodeClient)(nil)
	_ NodeMaintenanceClient = (*HTTPNodeClient)(nil)
)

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

// SweepGC instructs the Storage Node at targetAddress to delete local chunks not in activeHashes
// whose modification time is older than minAge.
func (c *HTTPNodeClient) SweepGC(ctx context.Context, targetAddress string, activeHashes []string, minAge time.Duration) (protocol.GCSweepResponse, error) {
	if activeHashes == nil {
		activeHashes = []string{}
	}
	minAgeSec := int64(minAge.Seconds())
	if minAgeSec < 0 {
		minAgeSec = 0
	}
	payload, err := json.Marshal(protocol.GCSweepRequest{
		ActiveHashes:  activeHashes,
		MinAgeSeconds: minAgeSec,
	})
	if err != nil {
		return protocol.GCSweepResponse{}, fmt.Errorf("nodeclient: marshal gc request: %w", err)
	}

	endpoint := strings.TrimRight(targetAddress, "/") + "/gc"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return protocol.GCSweepResponse{}, fmt.Errorf("nodeclient: build gc request: %w", err)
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
		return protocol.GCSweepResponse{}, fmt.Errorf("nodeclient: post %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return protocol.GCSweepResponse{}, fmt.Errorf("nodeclient: gc on %s returned HTTP %d", targetAddress, resp.StatusCode)
	}
	var out protocol.GCSweepResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return protocol.GCSweepResponse{}, fmt.Errorf("nodeclient: decode gc response from %s: %w", targetAddress, err)
	}
	return out, nil
}

// VerifyChunks asks the Storage Node at targetAddress to recompute SHA-256 digests of chunkHashes on disk.
func (c *HTTPNodeClient) VerifyChunks(ctx context.Context, targetAddress string, chunkHashes []string) (protocol.VerifyChunksResponse, error) {
	if chunkHashes == nil {
		chunkHashes = []string{}
	}
	payload, err := json.Marshal(protocol.VerifyChunksRequest{ChunkHashes: chunkHashes})
	if err != nil {
		return protocol.VerifyChunksResponse{}, fmt.Errorf("nodeclient: marshal verify request: %w", err)
	}

	endpoint := strings.TrimRight(targetAddress, "/") + "/chunks/verify"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return protocol.VerifyChunksResponse{}, fmt.Errorf("nodeclient: build verify request: %w", err)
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
		return protocol.VerifyChunksResponse{}, fmt.Errorf("nodeclient: post %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return protocol.VerifyChunksResponse{}, fmt.Errorf("nodeclient: verify on %s returned HTTP %d", targetAddress, resp.StatusCode)
	}
	var out protocol.VerifyChunksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&out); err != nil {
		return protocol.VerifyChunksResponse{}, fmt.Errorf("nodeclient: decode verify response from %s: %w", targetAddress, err)
	}
	return out, nil
}

// DeleteChunk instructs the Storage Node at targetAddress to delete a single chunk blob on disk.
// A 404 Not Found response is treated as idempotent success.
func (c *HTTPNodeClient) DeleteChunk(ctx context.Context, targetAddress, chunkHash string) error {
	endpoint := strings.TrimRight(targetAddress, "/") + "/chunks/" + chunkHash
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return fmt.Errorf("nodeclient: build delete chunk request: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		req.Header.Set(observability.HeaderTraceID, traceID)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("nodeclient: delete %s: %w", endpoint, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("nodeclient: delete chunk %s on %s returned HTTP %d", chunkHash, targetAddress, resp.StatusCode)
	}
	return nil
}
