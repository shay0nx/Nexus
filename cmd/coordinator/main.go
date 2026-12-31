// Command coordinator is the NEXUS Control Plane server.
//
// Architecture:
//   - Modular Monolith following Layered Architecture:
//     Handler (HTTP) -> Service (business logic) -> Repository (CachingProxy + SQLite) -> DB.
//   - Manages Storage Node registration/heartbeats, zero-knowledge file metadata H(ID),
//     adaptive/fixed replication strategies, State-pattern replica health, and self-healing.
//   - Never touches plaintext file data or encrypted chunk payloads (Control Plane only).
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
	"strconv"
	"strings"
	"syscall"
	"time"

	"nexus/internal/coordinator/config"
	"nexus/internal/coordinator/db"
	"nexus/internal/coordinator/events"
	"nexus/internal/coordinator/handler"
	"nexus/internal/coordinator/middleware"
	"nexus/internal/coordinator/replication"
	"nexus/internal/coordinator/repository"
	"nexus/internal/coordinator/service"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

func main() {
	defs := config.Defaults()

	port := flag.Int("port", defs.Port, "HTTP listen port")
	dbPath := flag.String("db", defs.DBPath, "SQLite database file path")
	strategyName := flag.String("strategy", defs.Strategy, "replication strategy: adaptive|fixed")
	minReplicas := flag.Int("min-replicas", defs.MinReplicas, "minimum target replicas per chunk")
	maxReplicas := flag.Int("max-replicas", defs.MaxReplicas, "maximum target replicas per chunk")
	hotThresholdsStr := flag.String("hot-thresholds", "5,15,30", "comma-separated access_count thresholds for adaptive scale-up")
	heartbeatTimeout := flag.Duration("heartbeat-timeout", defs.HeartbeatTimeout, "duration after which a silent node is marked DOWN")
	monitorInterval := flag.Duration("monitor-interval", defs.MonitorInterval, "background health monitor and reconcile interval")
	cacheTTL := flag.Duration("cache-ttl", defs.CacheTTL, "TTL for CachingMetadataProxy file location lookups")
	nodeToken := flag.String("node-token", "", "override NEXUS_NODE_TOKEN for role 'node' (also sent to Storage Nodes on POST /replicate)")
	clientToken := flag.String("client-token", "", "override NEXUS_CLIENT_TOKEN for role 'client'")
	adminToken := flag.String("admin-token", "", "override NEXUS_ADMIN_TOKEN for role 'admin'")
	flag.Parse()

	logStore := observability.NewLogStore(observability.DefaultLogStoreCapacity)
	logger := observability.NewLoggerWithStore(os.Stdout, "coordinator", slog.LevelInfo, logStore)
	bootCtx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())

	// [SADP: Zero-Trust RBAC & Decorator Middleware] - Enforces least-privilege role separation (node / client / admin) via constant-time bearer token verification without hardcoding secrets.
	roleTokens := protocol.LoadRoleTokensFromEnv().WithOverrides(*nodeToken, *clientToken, *adminToken)
	if roleTokens.UsingFallbacks() {
		logger.Warn(bootCtx, "using local-demo fallback RBAC tokens; set NEXUS_NODE_TOKEN, NEXUS_CLIENT_TOKEN, NEXUS_ADMIN_TOKEN in production",
			"fallbackRoles", strings.Join(roleTokens.FallbackRoles, ","),
		)
	}

	thresholds, err := parseThresholds(*hotThresholdsStr)
	if err != nil {
		logger.Error(bootCtx, "invalid -hot-thresholds flag", "value", *hotThresholdsStr, "error", err.Error())
		os.Exit(1)
	}

	// [SADP: Singleton Pattern] Initialize AppConfig once, then inject concrete values into lower layers (DIP).
	cfg := config.Init(config.AppConfig{
		Port:             *port,
		DBPath:           *dbPath,
		Strategy:         *strategyName,
		MinReplicas:      *minReplicas,
		MaxReplicas:      *maxReplicas,
		HotThresholds:    thresholds,
		HeartbeatTimeout: *heartbeatTimeout,
		MonitorInterval:  *monitorInterval,
		CacheTTL:         *cacheTTL,
		NodeToken:        roleTokens.Node,
		RateLimitRPS:     defs.RateLimitRPS,
		RateLimitBurst:   defs.RateLimitBurst,
	})

	// [SADP: Singleton Pattern] Initialize the shared SQLite connection pool.
	sqlDB, err := db.Instance(cfg.DBPath)
	if err != nil {
		logger.Error(bootCtx, "failed to initialize sqlite database", "db", cfg.DBPath, "error", err.Error())
		os.Exit(1)
	}
	defer func() {
		_ = sqlDB.Close()
	}()

	// [SADP: Proxy Pattern - Cache-Aside with TTL] Wrap SQLiteMetadataRepository with TTL caching proxy.
	baseRepo := repository.NewSQLiteMetadataRepository(sqlDB)
	repo := repository.NewCachingMetadataProxy(baseRepo, cfg.CacheTTL)

	// [SADP: Strategy Pattern & OCP] Instantiate selected replication policy.
	strategy, err := replication.NewStrategy(cfg.Strategy, cfg.HotThresholds)
	if err != nil {
		logger.Error(bootCtx, "failed to initialize replication strategy", "strategy", cfg.Strategy, "error", err.Error())
		os.Exit(1)
	}

	// [SADP: Observer Pattern] Wire EventBus, Service, and ReplicationManager.
	bus := events.NewEventBus()
	nodeClient := service.NewHTTPNodeClient(cfg.NodeToken, 30*time.Second)
	svc := service.New(repo, strategy, bus, nodeClient, logger, service.Config{
		MinReplicas:      cfg.MinReplicas,
		MaxReplicas:      cfg.MaxReplicas,
		HeartbeatTimeout: cfg.HeartbeatTimeout,
		MonitorInterval:  cfg.MonitorInterval,
	})
	mgr := replication.NewManager(bus, svc, logger, 256)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mgr.Start(ctx)
	go svc.RunMonitor(ctx)

	mux := http.NewServeMux()
	handler.New(svc, logger, handler.WithLogStore(logStore)).Register(mux)

	// [SADP: Decorator Pattern - HTTP Middleware Stack] Logging -> RateLimit -> Auth (RBAC) -> mux.
	wrapped := middleware.Chain(
		mux,
		middleware.LoggingMiddleware(logger),
		middleware.RateLimitMiddleware(middleware.NewTokenBucket(cfg.RateLimitRPS, cfg.RateLimitBurst)),
		middleware.AuthMiddleware(roleTokens),
	)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           wrapped,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info(bootCtx, "coordinator starting",
			"port", cfg.Port,
			"db", cfg.DBPath,
			"strategy", strategy.Name(),
			"minReplicas", cfg.MinReplicas,
			"maxReplicas", cfg.MaxReplicas,
		)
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
	logger.Info(bootCtx, "coordinator stopped")
}

func parseThresholds(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("threshold %q must be a positive integer", p)
		}
		out = append(out, v)
	}
	return out, nil
}
