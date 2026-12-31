// Command storagenode is a stateless NEXUS Data Plane HTTP worker.
//
// Architecture:
//   - Independent stateless HTTP server storing opaque encrypted chunks in a local disk directory.
//   - Clients upload and download encrypted chunks directly to/from Storage Nodes, bypassing the Coordinator.
//   - Registers with the Coordinator on startup and sends periodic heartbeats reporting free space and chunk count.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nexus/internal/auth"
	"nexus/internal/observability"
	"nexus/internal/protocol"
	"nexus/internal/storagenode/handler"
	"nexus/internal/storagenode/middleware"
	"nexus/internal/storagenode/registrar"
	"nexus/internal/storagenode/store"
)

func main() {
	port := flag.Int("port", 9001, "HTTP listen port")
	dir := flag.String("dir", "./data/storagenode", "local directory for storing encrypted chunks")
	id := flag.String("id", "", "unique storage node ID (default: node-<port>)")
	coordinatorURL := flag.String("coordinator", "http://localhost:8080", "Coordinator base URL")
	token := flag.String("token", "", "override NEXUS_NODE_TOKEN for role 'node'")
	clientToken := flag.String("client-token", "", "override NEXUS_CLIENT_TOKEN for legacy client auth")
	jwtSecretFlag := flag.String("jwt-secret", "", "override NEXUS_JWT_SECRET for verifying user JWTs on /chunks/{hash}")
	advertise := flag.String("advertise", "", "externally reachable base URL advertised to Coordinator and clients (default: http://localhost:<port>)")
	flag.Parse()

	nodeID := *id
	if nodeID == "" {
		nodeID = fmt.Sprintf("node-%d", *port)
	}
	advertiseURL := *advertise
	if advertiseURL == "" {
		advertiseURL = fmt.Sprintf("http://localhost:%d", *port)
	}

	logger := observability.NewLogger(os.Stdout, "storagenode", slog.LevelInfo).With("nodeId", nodeID)
	bootCtx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())

	// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
	roleTokens := protocol.LoadRoleTokensFromEnv().WithOverrides(*token, *clientToken, "")
	if roleTokens.UsingFallbacks() {
		logger.Warn(bootCtx, "using local-demo fallback RBAC tokens; set NEXUS_NODE_TOKEN in production",
			"fallbackRoles", strings.Join(roleTokens.FallbackRoles, ","),
		)
	}
	rawJWTSecret := strings.TrimSpace(*jwtSecretFlag)
	if rawJWTSecret == "" {
		rawJWTSecret = strings.TrimSpace(os.Getenv(auth.EnvJWTSecret))
	}
	var jwtSecret []byte
	if rawJWTSecret != "" {
		jwtSecret = []byte(rawJWTSecret)
	}

	diskStore, err := store.NewDiskChunkStore(*dir)
	if err != nil {
		logger.Error(bootCtx, "failed to initialize disk chunk store", "dir", *dir, "error", err.Error())
		os.Exit(1)
	}

	h := handler.New(diskStore, logger, handler.Config{
		NodeID:       nodeID,
		ClusterToken: roleTokens.Node,
	})

	mux := http.NewServeMux()
	h.Register(mux)

	wrapped := middleware.Chain(
		mux,
		middleware.LoggingMiddleware(logger),
		middleware.AuthMiddleware(roleTokens, jwtSecret, "/health"),
		middleware.RateLimitMiddleware(middleware.NewTokenBucket(200, 400)),
	)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", *port),
		Handler:           wrapped,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := registrar.New(registrar.Config{
		CoordinatorURL: *coordinatorURL,
		NodeID:         nodeID,
		Address:        advertiseURL,
		Token:          roleTokens.Node,
		Interval:       3 * time.Second,
	}, diskStore, logger)
	go reg.Run(ctx)

	errCh := make(chan error, 1)
	go func() {
		logger.Info(bootCtx, "storagenode starting", "port", *port, "dir", *dir, "advertise", advertiseURL, "coordinator", *coordinatorURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info(bootCtx, "shutdown signal received")
	case err := <-errCh:
		if err != nil {
			logger.Error(bootCtx, "http server failed", "error", err.Error())
			os.Exit(1)
		}
		return
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error(bootCtx, "graceful shutdown failed", "error", err.Error())
		os.Exit(1)
	}
	logger.Info(bootCtx, "storagenode stopped")
}
