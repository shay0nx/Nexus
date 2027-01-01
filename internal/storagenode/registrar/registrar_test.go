package registrar

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"nexus/internal/protocol"
)

type fakeStats struct{}

func (fakeStats) FreeBytes() (uint64, error) { return 1 << 30, nil }
func (fakeStats) Count() (int, error)        { return 3, nil }

func TestRegistrarSendsNodeBearerToken(t *testing.T) {
	var (
		mu             sync.Mutex
		registerAuth   string
		heartbeatAuth  string
		heartbeatCount int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case protocol.PathNodesRegister:
			registerAuth = r.Header.Get("Authorization")
		case protocol.PathNodesHeartbeat:
			heartbeatAuth = r.Header.Get("Authorization")
			heartbeatCount++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg := New(Config{
		CoordinatorURL: srv.URL,
		NodeID:         "node-test-1",
		Address:        "http://localhost:9001",
		Token:          "node-secret-xyz",
		Interval:       20 * time.Millisecond,
		HTTPClient:     srv.Client(),
	}, fakeStats{}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	reg.Run(ctx)

	mu.Lock()
	defer mu.Unlock()
	if registerAuth != "Bearer node-secret-xyz" {
		t.Fatalf("POST /nodes/register Authorization = %q, want %q", registerAuth, "Bearer node-secret-xyz")
	}
	if heartbeatCount == 0 || heartbeatAuth != "Bearer node-secret-xyz" {
		t.Fatalf("POST /nodes/heartbeat count=%d Authorization=%q, want >=1 and %q", heartbeatCount, heartbeatAuth, "Bearer node-secret-xyz")
	}
}
