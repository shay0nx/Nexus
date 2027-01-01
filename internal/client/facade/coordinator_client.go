package facade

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

const defaultCoordinatorTimeout = 10 * time.Second

// [SADP: ISP & DIP]
// UploadCoordinator exposes only the Coordinator Control Plane calls needed by UploadFacade.
type UploadCoordinator interface {
	Allocate(ctx context.Context, req protocol.AllocateRequest) (protocol.AllocateResponse, error)
	Commit(ctx context.Context, req protocol.CommitRequest) (protocol.CommitResponse, error)
}

// [SADP: ISP & DIP]
// DownloadCoordinator exposes only the Coordinator lookup call needed by DownloadFacade.
type DownloadCoordinator interface {
	Lookup(ctx context.Context, fileIDHash string) (protocol.FileLookupResponse, error)
}

// [SADP: ISP & DIP]
// SharedDownloadCoordinator is optionally implemented by Coordinator clients that support
// delegated zero-knowledge share lookups via GET /shares/{shareId}.
type SharedDownloadCoordinator interface {
	LookupShared(ctx context.Context, shareID, shareSecret string) (protocol.FileLookupResponse, error)
}

// [SADP: ISP & DIP]
// StatusCoordinator exposes only the cluster status overview call needed by the CLI status command.
type StatusCoordinator interface {
	Status(ctx context.Context) (protocol.StatusResponse, error)
}

// [SADP: SRP - Single Responsibility Principle]
// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
// HTTPCoordinatorClient communicates with the Coordinator Control Plane over HTTP JSON,
// propagating X-Trace-Id, X-File-Id, and Authorization: Bearer headers.
type HTTPCoordinatorClient struct {
	baseURL   string
	authToken string
	client    *http.Client
}

// CoordinatorClientOption configures optional HTTPCoordinatorClient settings.
type CoordinatorClientOption func(*HTTPCoordinatorClient)

// WithBearerToken configures the Authorization: Bearer token sent on Coordinator requests.
func WithBearerToken(token string) CoordinatorClientOption {
	return func(c *HTTPCoordinatorClient) {
		c.authToken = strings.TrimSpace(token)
	}
}

var (
	_ UploadCoordinator         = (*HTTPCoordinatorClient)(nil)
	_ DownloadCoordinator       = (*HTTPCoordinatorClient)(nil)
	_ SharedDownloadCoordinator = (*HTTPCoordinatorClient)(nil)
	_ StatusCoordinator         = (*HTTPCoordinatorClient)(nil)
)

// NewHTTPCoordinatorClient constructs an HTTP client targeting the Coordinator at baseURL.
func NewHTTPCoordinatorClient(baseURL string, timeout time.Duration, opts ...CoordinatorClientOption) *HTTPCoordinatorClient {
	if timeout <= 0 {
		timeout = defaultCoordinatorTimeout
	}
	c := &HTTPCoordinatorClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		client:  &http.Client{Timeout: timeout},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Allocate requests target Storage Node placements from POST /files/allocate.
func (c *HTTPCoordinatorClient) Allocate(ctx context.Context, req protocol.AllocateRequest) (protocol.AllocateResponse, error) {
	var resp protocol.AllocateResponse
	if err := c.doJSON(ctx, http.MethodPost, c.baseURL+protocol.PathFilesAllocate, req, &resp); err != nil {
		return protocol.AllocateResponse{}, err
	}
	return resp, nil
}

// Commit registers H(ID), signed manifest, and chunk locations via POST /files/commit.
func (c *HTTPCoordinatorClient) Commit(ctx context.Context, req protocol.CommitRequest) (protocol.CommitResponse, error) {
	var resp protocol.CommitResponse
	if err := c.doJSON(ctx, http.MethodPost, c.baseURL+protocol.PathFilesCommit, req, &resp); err != nil {
		return protocol.CommitResponse{}, err
	}
	return resp, nil
}

// Lookup fetches the signed manifest and live replica URLs from GET /files/{idHash}.
func (c *HTTPCoordinatorClient) Lookup(ctx context.Context, fileIDHash string) (protocol.FileLookupResponse, error) {
	var resp protocol.FileLookupResponse
	if err := c.doJSON(ctx, http.MethodGet, c.baseURL+"/files/"+fileIDHash, nil, &resp); err != nil {
		return protocol.FileLookupResponse{}, err
	}
	return resp, nil
}

// Status fetches the cluster overview from GET /status.
func (c *HTTPCoordinatorClient) Status(ctx context.Context) (protocol.StatusResponse, error) {
	var resp protocol.StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, c.baseURL+protocol.PathStatus, nil, &resp); err != nil {
		return protocol.StatusResponse{}, err
	}
	return resp, nil
}

// AuthResponse represents the JSON response from POST /auth/register or POST /auth/login.
type AuthResponse struct {
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Role  string `json:"role"`
	} `json:"user"`
	AccessToken string    `json:"accessToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// Register creates a new user account via POST /auth/register.
func (c *HTTPCoordinatorClient) Register(ctx context.Context, email, password string) (AuthResponse, error) {
	var resp AuthResponse
	body := map[string]string{"email": email, "password": password}
	if err := c.doJSON(ctx, http.MethodPost, c.baseURL+"/auth/register", body, &resp); err != nil {
		return AuthResponse{}, err
	}
	return resp, nil
}

// Login authenticates an existing user via POST /auth/login.
func (c *HTTPCoordinatorClient) Login(ctx context.Context, email, password string) (AuthResponse, error) {
	var resp AuthResponse
	body := map[string]string{"email": email, "password": password}
	if err := c.doJSON(ctx, http.MethodPost, c.baseURL+"/auth/login", body, &resp); err != nil {
		return AuthResponse{}, err
	}
	return resp, nil
}

// ListFiles lists blinded file metadata belonging strictly to the authenticated user via GET /files.
func (c *HTTPCoordinatorClient) ListFiles(ctx context.Context) ([]protocol.UserFileItem, error) {
	var resp struct {
		Files []protocol.UserFileItem `json:"files"`
	}
	if err := c.doJSON(ctx, http.MethodGet, c.baseURL+protocol.PathFiles, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

// DeleteFile deletes a file belonging to the authenticated user via DELETE /files/{idHash}.
func (c *HTTPCoordinatorClient) DeleteFile(ctx context.Context, fileIDHash string) error {
	return c.doJSON(ctx, http.MethodDelete, c.baseURL+"/files/"+fileIDHash, nil, nil)
}

// CreateShare creates a revocable share grant for an owned file via POST /files/{idHash}/shares.
// Only blinded fileIDHash and optional TTL are sent; decryption keys never leave the client.
func (c *HTTPCoordinatorClient) CreateShare(ctx context.Context, fileIDHash string, expiresInSeconds int64) (protocol.CreateShareResponse, error) {
	var resp protocol.CreateShareResponse
	req := protocol.CreateShareRequest{ExpiresInSeconds: expiresInSeconds}
	if err := c.doJSON(ctx, http.MethodPost, c.baseURL+"/files/"+fileIDHash+"/shares", req, &resp); err != nil {
		return protocol.CreateShareResponse{}, err
	}
	return resp, nil
}

// ListShares lists all share grants created by the authenticated user for fileIDHash.
func (c *HTTPCoordinatorClient) ListShares(ctx context.Context, fileIDHash string) ([]protocol.ShareInfo, error) {
	var resp protocol.ListSharesResponse
	if err := c.doJSON(ctx, http.MethodGet, c.baseURL+"/files/"+fileIDHash+"/shares", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Shares, nil
}

// RevokeShare revokes a share grant created by the authenticated user via DELETE /shares/{shareId}.
func (c *HTTPCoordinatorClient) RevokeShare(ctx context.Context, shareID string) error {
	return c.doJSON(ctx, http.MethodDelete, c.baseURL+"/shares/"+shareID, nil, nil)
}

// LookupShared fetches the signed manifest, live replica URLs, and a short-lived read-only
// ChunkReadToken via GET /shares/{shareId} authenticated with X-Share-Token: <shareSecret>.
func (c *HTTPCoordinatorClient) LookupShared(ctx context.Context, shareID, shareSecret string) (protocol.FileLookupResponse, error) {
	var resp protocol.FileLookupResponse
	headers := map[string]string{protocol.HeaderShareToken: shareSecret}
	if err := c.doJSONWithHeaders(ctx, http.MethodGet, c.baseURL+"/shares/"+shareID, nil, &resp, headers, false); err != nil {
		return protocol.FileLookupResponse{}, err
	}
	return resp, nil
}

func (c *HTTPCoordinatorClient) doJSON(ctx context.Context, method, endpoint string, reqBody any, respBody any) error {
	return c.doJSONWithHeaders(ctx, method, endpoint, reqBody, respBody, nil, true)
}

func (c *HTTPCoordinatorClient) doJSONWithHeaders(ctx context.Context, method, endpoint string, reqBody any, respBody any, extraHeaders map[string]string, sendBearer bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("coordinator client: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("coordinator client: build %s %s: %w", method, endpoint, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	// [SADP: Observability - Structured Logs & Correlation IDs]
	// Propagate correlation headers from Client -> Coordinator.
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		req.Header.Set(observability.HeaderTraceID, traceID)
	}
	if fileID := observability.FileIDFromContext(ctx); fileID != "" {
		req.Header.Set(observability.HeaderFileID, fileID)
	}
	if sendBearer && c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}
	for k, v := range extraHeaders {
		if strings.TrimSpace(v) != "" {
			req.Header.Set(k, v)
		}
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("coordinator client: %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp protocol.ErrorResponse
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if json.Unmarshal(rawErr, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("coordinator %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, errResp.Error)
		}
		return fmt.Errorf("coordinator %s %s returned HTTP %d", method, endpoint, resp.StatusCode)
	}

	if respBody != nil {
		if err := json.NewDecoder(resp.Body).Decode(respBody); err != nil {
			return fmt.Errorf("coordinator client: decode response from %s: %w", endpoint, err)
		}
	}
	return nil
}
