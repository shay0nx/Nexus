// Command client is the NEXUS zero-knowledge CLI client.
//
// Architecture:
//   - Performs all encryption (Hybrid ML-KEM-768 + X25519 + XChaCha20-Poly1305 STREAM),
//     optional PURBS bucket padding, chunking, and Ed25519 manifest signing locally.
//   - Uses UploadFacade and DownloadFacade ([SADP: Facade Pattern]) to coordinate metadata
//     with the Coordinator and transfer encrypted chunks directly to/from Storage Nodes
//     using ResilientChunkFetcher (Timeout + Retry with Backoff + Fallback).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"nexus/internal/client/facade"
	"nexus/internal/client/resilience"
	"nexus/internal/client/vault"
	clientweb "nexus/internal/client/web"
	nxcrypto "nexus/internal/crypto"
	"nexus/internal/observability"
	"nexus/internal/protocol"
)

func main() {
	defaultCoord := os.Getenv("NEXUS_COORDINATOR")
	if defaultCoord == "" {
		defaultCoord = "http://localhost:8080"
	}
	defaultToken := firstNonEmpty(os.Getenv("NEXUS_AUTH_TOKEN"), os.Getenv("NEXUS_CLIENT_TOKEN"))
	defaultEmail := os.Getenv("NEXUS_USER_EMAIL")
	defaultPassword := os.Getenv("NEXUS_USER_PASSWORD")

	globalFS := flag.NewFlagSet("client", flag.ContinueOnError)
	globalFS.SetOutput(os.Stderr)
	globalCoord := globalFS.String("coordinator", defaultCoord, "Coordinator base URL")
	globalToken := globalFS.String("token", defaultToken, "JWT access token (or NEXUS_AUTH_TOKEN)")
	globalClientToken := globalFS.String("client-token", "", "alias for -token (JWT access token)")
	globalEmail := globalFS.String("email", defaultEmail, "user email for CLI login (or NEXUS_USER_EMAIL)")
	globalPassword := globalFS.String("password", defaultPassword, "user password for CLI login (or NEXUS_USER_PASSWORD)")
	globalQuiet := globalFS.Bool("quiet", false, "suppress structured JSON logs on stderr")
	globalWeb := globalFS.Bool("web", false, "launch the local zero-build Client Web UI portal")
	globalAddr := globalFS.String("addr", ":8090", "listen address for -web mode (default: :8090)")
	globalVault := globalFS.String("vault", "", "path to local client vault JSON (default: ~/.nexus/vault.json)")
	globalFS.Usage = printUsage

	if err := globalFS.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}

	effectiveToken := firstNonEmpty(*globalClientToken, *globalToken)

	if *globalWeb {
		if err := runWeb(*globalAddr, *globalCoord, *globalVault, *globalQuiet); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	args := globalFS.Args()
	if len(args) == 0 {
		printUsage()
		os.Exit(2)
	}

	subcmd := args[0]
	subArgs := args[1:]

	var err error
	switch subcmd {
	case "register":
		err = runRegister(subArgs, *globalCoord)
	case "login":
		err = runLogin(subArgs, *globalCoord)
	case "upload":
		err = runUpload(subArgs, *globalCoord, effectiveToken, *globalEmail, *globalPassword, *globalQuiet)
	case "download":
		err = runDownload(subArgs, *globalCoord, effectiveToken, *globalEmail, *globalPassword, *globalQuiet)
	case "share":
		err = runShare(subArgs, *globalCoord, effectiveToken, *globalEmail, *globalPassword, *globalQuiet)
	case "revoke-share":
		err = runRevokeShare(subArgs, *globalCoord, effectiveToken, *globalEmail, *globalPassword, *globalQuiet)
	case "status":
		err = runStatus(subArgs, *globalCoord, effectiveToken, *globalEmail, *globalPassword, *globalQuiet)
	case "web":
		err = runWebSubcommand(subArgs, *globalAddr, *globalCoord, *globalVault, *globalQuiet)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", subcmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func resolveCLIAuthToken(ctx context.Context, coordURL, explicitToken, email, password string) (string, error) {
	if tok := strings.TrimSpace(explicitToken); tok != "" {
		return tok, nil
	}
	if strings.TrimSpace(email) != "" && strings.TrimSpace(password) != "" {
		coord := facade.NewHTTPCoordinatorClient(coordURL, 10*time.Second)
		resp, err := coord.Login(ctx, email, password)
		if err != nil {
			return "", fmt.Errorf("cli login failed: %w", err)
		}
		return resp.AccessToken, nil
	}
	return "", nil
}

func runRegister(args []string, defaultCoord string) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	email := fs.String("email", "", "email address (required)")
	password := fs.String("password", "", "password, min 8 chars (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	coord := facade.NewHTTPCoordinatorClient(*coordURL, 10*time.Second)
	resp, err := coord.Register(context.Background(), *email, *password)
	if err != nil {
		return err
	}
	fmt.Printf("Registered %s (role=%s)\nAccess Token: %s\n", resp.User.Email, resp.User.Role, resp.AccessToken)
	return nil
}

func runLogin(args []string, defaultCoord string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	email := fs.String("email", "", "email address (required)")
	password := fs.String("password", "", "password (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	coord := facade.NewHTTPCoordinatorClient(*coordURL, 10*time.Second)
	resp, err := coord.Login(context.Background(), *email, *password)
	if err != nil {
		return err
	}
	fmt.Printf("Logged in as %s (role=%s)\nAccess Token: %s\n", resp.User.Email, resp.User.Role, resp.AccessToken)
	return nil
}

func runUpload(args []string, defaultCoord, defaultToken, defaultEmail, defaultPassword string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	filePath := fs.String("file", "", "path to file to encrypt and upload (required)")
	pad := fs.Bool("pad", false, "enable PURBS fixed-size bucket padding (1 MiB / 5 MiB)")
	chunkSize := fs.Int("chunk-size", facade.DefaultChunkSize, "plaintext chunk size in bytes")
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	clientToken := fs.String("client-token", "", "JWT access token")
	token := fs.String("token", "", "JWT access token")
	email := fs.String("email", defaultEmail, "user email for login")
	password := fs.String("password", defaultPassword, "user password for login")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) == "" {
		return fmt.Errorf("-file is required (usage: client upload -file <path> [-pad])")
	}

	ctx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())
	effectiveToken, err := resolveCLIAuthToken(ctx, *coordURL, firstNonEmpty(*clientToken, *token, defaultToken), *email, *password)
	if err != nil {
		return err
	}

	logger := newClientLogger(*quiet)
	coord := facade.NewHTTPCoordinatorClient(*coordURL, 15*time.Second, facade.WithBearerToken(effectiveToken))
	pusher := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 5 * time.Second,
		MaxRetries:     2,
		InitialBackoff: 150 * time.Millisecond,
		AuthToken:      effectiveToken,
	}, logger)
	factory := nxcrypto.NewCryptoProviderFactory()

	upFacade := facade.NewUploadFacade(factory, coord, pusher, logger, facade.UploadConfig{
		ChunkSize:     *chunkSize,
		EnablePadding: *pad,
	})

	res, err := upFacade.Upload(ctx, *filePath)
	if err != nil {
		return err
	}

	paddingStatus := "disabled"
	if res.Padded {
		paddingStatus = "enabled (PURBS)"
	}
	fmt.Println("NEXUS Zero-Knowledge Upload Complete")
	fmt.Printf("  File:           %s (%s)\n", res.OriginalFilename, humanBytes(uint64(res.PlaintextBytes)))
	fmt.Printf("  Ciphertext:     %s across %d chunk(s), %d replica(s) each\n", humanBytes(uint64(res.UploadedBytes)), res.ChunkCount, res.Replicas)
	fmt.Printf("  PURBS Padding:  %s\n", paddingStatus)
	fmt.Printf("  Coordinator ID: %s\n", res.FileIDHash)
	fmt.Printf("  Health State:   %s\n", res.HealthState)
	fmt.Printf("  Trace ID:       %s\n", res.TraceID)
	fmt.Printf("  Share Token:    %s\n", res.ShareToken)
	fmt.Printf("  Share Link:     %s\n", res.ShareLink)
	return nil
}

func runDownload(args []string, defaultCoord, defaultToken, defaultEmail, defaultPassword string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	shareID := fs.String("id", "", "zero-knowledge share token or link (required)")
	outDir := fs.String("out", ".", "output directory for the decrypted file")
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	clientToken := fs.String("client-token", "", "JWT access token")
	token := fs.String("token", "", "JWT access token")
	email := fs.String("email", defaultEmail, "user email for login")
	password := fs.String("password", defaultPassword, "user password for login")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*shareID) == "" {
		return fmt.Errorf("-id is required (usage: client download -id <shareToken> -out <dir>)")
	}

	ctx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())
	effectiveToken, err := resolveCLIAuthToken(ctx, *coordURL, firstNonEmpty(*clientToken, *token, defaultToken), *email, *password)
	if err != nil {
		return err
	}

	logger := newClientLogger(*quiet)
	coord := facade.NewHTTPCoordinatorClient(*coordURL, 15*time.Second, facade.WithBearerToken(effectiveToken))
	fetcher := resilience.NewResilientChunkFetcher(resilience.Config{
		AttemptTimeout: 2 * time.Second,
		MaxRetries:     2,
		InitialBackoff: 150 * time.Millisecond,
		AuthToken:      effectiveToken,
	}, logger)
	factory := nxcrypto.NewCryptoProviderFactory()

	dlFacade := facade.NewDownloadFacade(factory, coord, fetcher, logger)

	res, err := dlFacade.Download(ctx, *shareID, *outDir)
	if err != nil {
		return err
	}

	fmt.Println("NEXUS Zero-Knowledge Download Complete")
	fmt.Printf("  Saved To:       %s (%s)\n", res.OutputPath, humanBytes(uint64(res.PlaintextBytes)))
	fmt.Printf("  Chunks Verified:%d\n", res.ChunkCount)
	fmt.Printf("  Coordinator ID: %s\n", res.FileIDHash)
	fmt.Printf("  Trace ID:       %s\n", res.TraceID)
	return nil
}

func runShare(args []string, defaultCoord, defaultToken, defaultEmail, defaultPassword string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ownerToken := fs.String("id", "", "owner zero-knowledge token (nexus1.<...>) (required)")
	ttl := fs.Duration("ttl", 0, "optional share expiry duration (e.g. 24h; 0 = never expires)")
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	clientToken := fs.String("client-token", "", "JWT access token")
	token := fs.String("token", "", "JWT access token")
	email := fs.String("email", defaultEmail, "user email for login")
	password := fs.String("password", defaultPassword, "user password for login")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*ownerToken) == "" {
		return fmt.Errorf("-id is required (usage: client share -id <nexus1.token> [-ttl 24h])")
	}
	if *ttl < 0 {
		return fmt.Errorf("-ttl must be >= 0")
	}
	_ = newClientLogger(*quiet)

	parsed, err := facade.ParseAnyShareToken(*ownerToken)
	if err != nil {
		return err
	}
	fileIDHash := nxcrypto.HashID(parsed.RawIDHex)

	ctx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())
	effectiveToken, err := resolveCLIAuthToken(ctx, *coordURL, firstNonEmpty(*clientToken, *token, defaultToken), *email, *password)
	if err != nil {
		return err
	}

	coord := facade.NewHTTPCoordinatorClient(*coordURL, 15*time.Second, facade.WithBearerToken(effectiveToken))
	resp, err := coord.CreateShare(ctx, fileIDHash, int64(ttl.Seconds()))
	if err != nil {
		return err
	}
	delegated, err := facade.FormatDelegatedShareToken(resp.ShareID, resp.ShareSecret, *ownerToken)
	if err != nil {
		return err
	}

	fmt.Println("NEXUS Zero-Knowledge Share Created")
	fmt.Printf("  Share ID:       %s\n", resp.ShareID)
	fmt.Printf("  Coordinator ID: %s\n", resp.FileIDHash)
	if resp.ExpiresAt != nil {
		fmt.Printf("  Expires At:     %s\n", resp.ExpiresAt.UTC().Format(time.RFC3339))
	} else {
		fmt.Println("  Expires At:     never")
	}
	fmt.Printf("  Share Token:    %s\n", delegated)
	return nil
}

func runRevokeShare(args []string, defaultCoord, defaultToken, defaultEmail, defaultPassword string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("revoke-share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	shareID := fs.String("share-id", "", "share ID to revoke (required)")
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	clientToken := fs.String("client-token", "", "JWT access token")
	token := fs.String("token", "", "JWT access token")
	email := fs.String("email", defaultEmail, "user email for login")
	password := fs.String("password", defaultPassword, "user password for login")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*shareID) == "" {
		return fmt.Errorf("-share-id is required (usage: client revoke-share -share-id <id>)")
	}
	_ = newClientLogger(*quiet)

	ctx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())
	effectiveToken, err := resolveCLIAuthToken(ctx, *coordURL, firstNonEmpty(*clientToken, *token, defaultToken), *email, *password)
	if err != nil {
		return err
	}

	coord := facade.NewHTTPCoordinatorClient(*coordURL, 15*time.Second, facade.WithBearerToken(effectiveToken))
	if err := coord.RevokeShare(ctx, strings.TrimSpace(*shareID)); err != nil {
		return err
	}
	fmt.Printf("Revoked share %s\n", strings.TrimSpace(*shareID))
	return nil
}

func runStatus(args []string, defaultCoord, defaultToken, defaultEmail, defaultPassword string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	token := fs.String("token", "", "admin JWT access token")
	email := fs.String("email", defaultEmail, "admin email for login")
	password := fs.String("password", defaultPassword, "admin password for login")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = newClientLogger(*quiet)

	ctx := observability.ContextWithTraceID(context.Background(), observability.NewTraceID())
	effectiveToken, err := resolveCLIAuthToken(ctx, *coordURL, firstNonEmpty(*token, defaultToken), *email, *password)
	if err != nil {
		return err
	}

	coord := facade.NewHTTPCoordinatorClient(*coordURL, 10*time.Second, facade.WithBearerToken(effectiveToken))
	st, err := coord.Status(ctx)
	if err != nil {
		return err
	}

	printStatus(os.Stdout, *coordURL, st)
	return nil
}

func printStatus(w io.Writer, coordURL string, st protocol.StatusResponse) {
	online, offline := 0, 0
	for _, n := range st.Nodes {
		if n.Live {
			online++
		} else {
			offline++
		}
	}

	fmt.Fprintf(w, "NEXUS Cluster Status (%s)\n", coordURL)
	fmt.Fprintf(w, "  Strategy: %s (replicas %d..%d) | Proxy Cache: %d hits / %d misses\n",
		st.Strategy, st.MinReplicas, st.MaxReplicas, st.Cache.Hits, st.Cache.Misses)
	fmt.Fprintf(w, "  Nodes:    %d total (%d ONLINE, %d OFFLINE) | Files: %d\n\n",
		len(st.Nodes), online, offline, len(st.Files))

	fmt.Fprintln(w, "STORAGE NODES")
	nw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(nw, "NODE ID\tSTATE\tADDRESS\tCHUNKS\tFREE SPACE\tLAST HEARTBEAT")
	for _, n := range st.Nodes {
		stateLabel := "OFFLINE"
		if n.Live {
			stateLabel = "ONLINE"
		}
		age := time.Since(n.LastHeartbeat).Truncate(time.Second)
		if age < 0 {
			age = 0
		}
		fmt.Fprintf(nw, "%s\t%s\t%s\t%d\t%s\t%s ago\n",
			n.NodeID, stateLabel, n.Address, n.ChunkCount, humanBytes(n.FreeBytes), age)
	}
	_ = nw.Flush()

	fmt.Fprintln(w, "\nFILES (Zero-Knowledge H(ID))")
	if len(st.Files) == 0 {
		fmt.Fprintln(w, "  (no files stored)")
		return
	}
	fw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(fw, "FILE ID HASH\tHEALTH\tACCESSES\tTARGET\tCHUNKS\tLIVE REPLICAS")
	for _, f := range st.Files {
		shortHash := f.FileIDHash
		if len(shortHash) > 16 {
			shortHash = shortHash[:16] + "..."
		}
		fmt.Fprintf(fw, "%s\t%s\t%d\t%d\t%d\tmin=%d %v\n",
			shortHash, f.HealthState, f.AccessCount, f.TargetReplicas, f.ChunkCount, f.MinLiveReplicas, f.LiveReplicaCounts)
	}
	_ = fw.Flush()
}

func newClientLogger(quiet bool) *observability.Logger {
	if quiet {
		return observability.NewLogger(io.Discard, "client", slog.LevelInfo)
	}
	return observability.NewLogger(os.Stderr, "client", slog.LevelInfo)
}

func humanBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.2f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func runWebSubcommand(args []string, defaultAddr, defaultCoord, defaultVault string, defaultQuiet bool) error {
	fs := flag.NewFlagSet("web", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", defaultAddr, "HTTP listen address for the Client Web UI")
	coordURL := fs.String("coordinator", defaultCoord, "Coordinator base URL")
	vaultPath := fs.String("vault", defaultVault, "path to local client vault JSON (default: ~/.nexus/vault.json)")
	quiet := fs.Bool("quiet", defaultQuiet, "suppress structured JSON logs on stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runWeb(*addr, *coordURL, *vaultPath, *quiet)
}

// [SADP: MVC / Presentation Layer & Zero-Knowledge Separation]
// runWeb serves the local zero-build Client Web UI on the user's machine so plaintext
// filenames, file contents, and encryption keys never touch the Coordinator.
func runWeb(addr, coordURL, vaultPath string, quiet bool) error {
	logger := newClientLogger(quiet)
	vaultStore, err := vault.NewStore(vaultPath)
	if err != nil {
		return err
	}

	factory := nxcrypto.NewCryptoProviderFactory()
	webSrv := clientweb.NewServer(clientweb.Config{
		CoordinatorURL: coordURL,
		ChunkSize:      facade.DefaultChunkSize,
	}, factory, vaultStore, logger)

	srv := &http.Server{
		Addr:              addr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      0, // Disabled so long-lived SSE upload streams never time out.
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	displayURL := addr
	if strings.HasPrefix(displayURL, ":") {
		displayURL = "http://localhost" + displayURL
	} else if !strings.HasPrefix(displayURL, "http://") && !strings.HasPrefix(displayURL, "https://") {
		displayURL = "http://" + displayURL
	}

	fmt.Printf("NEXUS Client Web UI listening on %s\n", displayURL)
	fmt.Printf("  Coordinator: %s\n", coordURL)
	fmt.Printf("  Local Vault: %s\n", vaultStore.Path())

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			return err
		}
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func printUsage() {
	fmt.Fprint(os.Stderr, `NEXUS Zero-Knowledge Post-Quantum Distributed Storage Client

Usage:
  client [global flags] <command> [command flags]
  client -web [-addr :8090] [-coordinator URL] [-vault PATH]

Commands:
  register  -email <email> -password <password> [-coordinator URL]
  login     -email <email> -password <password> [-coordinator URL]
  upload        -file <path> [-pad] [-chunk-size 262144] [-coordinator URL] [-token JWT | -email E -password P]
  download      -id <shareToken> [-out <dir>] [-coordinator URL] [-token JWT | -email E -password P]
  share         -id <nexus1.token> [-ttl 24h] [-coordinator URL] [-token JWT | -email E -password P]
  revoke-share  -share-id <id> [-coordinator URL] [-token JWT | -email E -password P]
  status        [-coordinator URL] [-token ADMIN_JWT | -email E -password P]
  web           [-addr :8090] [-coordinator URL] [-vault PATH]

Environment Variables:
  NEXUS_COORDINATOR    Default Coordinator URL (default: http://localhost:8080)
  NEXUS_AUTH_TOKEN     JWT access token for CLI commands
  NEXUS_USER_EMAIL     Optional email for automatic CLI login
  NEXUS_USER_PASSWORD  Optional password for automatic CLI login
`)
}
