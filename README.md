# NEXUS — Zero-Knowledge, Post-Quantum Secure Distributed File Storage

NEXUS is a zero-knowledge, post-quantum secure distributed file storage system with adaptive replication and automated self-healing, built in pure Go (1.24+) for **CSC 4273 (Software Architecture & Design Patterns)**.

### Core Guarantees
- **Zero-Knowledge Control & Data Planes:** All encryption, chunking, and signing happen locally on the Client. The Coordinator stores only blinded file IDs (`H(ID) = SHA-256(rawID)`), Ed25519-signed manifests (with the original filename hidden inside `encryptedMeta`), and chunk-to-node mappings. Storage Nodes hold only opaque ciphertext blobs named by their SHA-256 hash.
- **Post-Quantum Hybrid Cryptography:** Combines **ML-KEM-768** (`crypto/mlkem`) + **X25519** (`crypto/ecdh`) key encapsulation, **XChaCha20-Poly1305 STREAM** chunk encryption with sequential nonces and an end-of-stream flag (preventing reordering, duplication, truncation, and bit-flips), optional **PURBS** fixed-size bucket padding (1 MiB / 5 MiB), and **Ed25519** manifest signatures.
- **Adaptive Replication & Self-Healing:** Tracks file popularity to scale replicas dynamically (`AdaptivePopularityStrategy` vs. `FixedReplicationStrategy`), monitors node heartbeats, transitions file health via an explicit State machine (`HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY`), and triggers peer-to-peer chunk replication (`POST /replicate`) across surviving Storage Nodes.

---

## Architecture Overview

```text
                       ┌───────────────────────────────────────────────┐
                       │                 NEXUS Client                  │
                       │  UploadFacade / DownloadFacade (Facade)       │
                       │  CryptoProviderFactory (ML-KEM-768 + X25519   │
                       │   + XChaCha20-Poly1305 STREAM + Ed25519)      │
                       │  PaddingDecorator (PURBS)                     │
                       │  ResilientChunkFetcher (Timeout/Retry/Fallback│
                       └───────┬───────────────────────────────┬───────┘
          Control Plane        │                               │ Data Plane
    (H(ID), Manifest, URLs)    │                               │ (Direct Encrypted Chunks:
                               ▼                               │  PUT/GET /chunks/{hash})
┌──────────────────────────────────────────────────────┐       │
│        Coordinator (Modular Monolith - Layered)      │       │
│                                                      │       │
│  [Middleware Decorator] Logging -> RateLimit -> Auth (RBAC)  │       │
│  [Handler / MVC View]   REST API + GET /dashboard    │       │
│          │ CoordinatorAPI (DIP)                      │       │
│          ▼                                           │       │
│  [Service Layer]        CoordinatorService           │       │
│   ├─ Strategy:  AdaptivePopularity | Fixed           │       │
│   ├─ State:     Healthy | UnderReplicated | Repairing│       │
│   └─ Observer:  EventBus -> ReplicationManager ──────┼───┐   │
│          │ MetadataRepository (ISP & DIP)            │   │   │
│          ▼                                           │   │   │
│  [Proxy Layer]  CachingMetadataProxy (TTL Cache)     │   │   │
│  [Repository]   SQLiteMetadataRepository             │   │   │
│  [Singleton]    SQLite DB Pool + AppConfig           │   │   │
└──────────────────────────────────────────────────────┘   │   │
                   ▲  Heartbeats (3s)                      │   │
                   │  POST /nodes/register & /heartbeat    │   │
                   │                        POST /replicate│   │
        ┌──────────┴──────────┬────────────────────────────▼───▼──┐
        │   Storage Node 1    │   Storage Node 2..N (Stateless)   │
        │  [Middleware] Log -> AuthToken (RBAC) -> RateLimit      │
        │  [Handler]    /chunks/{hash}, /replicate, /health       │
        │  [DiskStore]  <dir>/<sha256hash> (opaque ciphertext)    │
        └─────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Prerequisites
- **Go 1.24+** (pure Go — zero CGo via `modernc.org/sqlite`, zero Node/npm required for the embedded Web Dashboard).

### 1. Run the Automated End-to-End Demo
The demo script builds all three binaries, boots 1 Coordinator (`-strategy=adaptive`) and 4 Storage Nodes (ports `9001–9004`), uploads a 650 KiB multi-chunk file, triggers popularity-based scale-up (`2 -> 3` replicas), kills a Storage Node (`kill -9`) and verifies self-healing after ~10s, and finally flips 1 byte of a chunk on disk to verify end-to-end client tamper rejection:

```bash
./scripts/demo.sh
```

To keep the cluster running at the end of the demo so you can inspect the live **Web Status Dashboard** at `http://localhost:8080/dashboard`:

```bash
PAUSE_DASHBOARD=1 ./scripts/demo.sh
```

### 2. Run Unit Tests & Static Checks
```bash
# Run all unit tests with the race detector
GOTOOLCHAIN=local go test -race -v ./internal/...

# Vet and build all binaries
make vet
make build
```

### 3. Run Manually (Step-by-Step)

#### Multi-User Auth, Zero-Trust RBAC & Environment Variables
NEXUS enforces Argon2id password hashing, signed HS256 JWTs (`HttpOnly; SameSite=Lax` cookies or `Authorization: Bearer`), rotating refresh tokens, strict SQL per-owner file isolation (`404 Not Found` even for `admin` on another user's file), and constant-time internal node auth:

| Environment Variable | Required | Purpose |
| :--- | :--- | :--- |
| `NEXUS_JWT_SECRET` | Yes (prod) | Shared HS256 signing key for user/admin JWTs (Coordinator & Storage Nodes). If unset on Coordinator, an ephemeral key is generated at startup with a warning. |
| `NEXUS_NODE_TOKEN` | Yes (prod) | Shared internal bearer token verified in constant time for Storage Node routes (`POST /nodes/register`, `POST /nodes/heartbeat`, `POST /replicate`, `DELETE /chunks/{hash}`). |
| `NEXUS_BOOTSTRAP_ADMIN_EMAIL` | Optional | Initial `admin` account email bootstrapped idempotently on Coordinator startup. |
| `NEXUS_BOOTSTRAP_ADMIN_PASSWORD` | Optional | Initial `admin` account password (min 8 chars) bootstrapped idempotently on Coordinator startup. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URL` | Optional | Enables Google OAuth 2.0 (Authorization Code + PKCE) at `/auth/google/login` and `/auth/google/callback` (keep callback on `:8080`); gracefully disabled when unset. |
| `NEXUS_WEB_UI_URL` | Optional | Base URL of the Client Web UI (e.g. `http://172-198-162-125.nip.io:8090`) that `/auth/google/callback` redirects back to after OAuth login or cancellation (defaults to relative `/` if unset). |

**Terminal 1 — Start Coordinator** (`-strategy=adaptive` or `-strategy=fixed`):
```bash
export NEXUS_NODE_TOKEN="replace-with-random-node-token"
export NEXUS_JWT_SECRET="replace-with-32byte-random-jwt-secret"
export NEXUS_BOOTSTRAP_ADMIN_EMAIL="admin@nexus.local"
export NEXUS_BOOTSTRAP_ADMIN_PASSWORD="ChangeMeAdmin!2026"
GOTOOLCHAIN=local go run ./cmd/coordinator \
  -port 8080 \
  -db ./data/coordinator.db \
  -strategy=adaptive \
  -min-replicas 2 \
  -max-replicas 3 \
  -hot-thresholds "2,5"
```

**Terminals 2–5 — Start Stateless Storage Nodes:**
```bash
export NEXUS_NODE_TOKEN="replace-with-random-node-token"
export NEXUS_JWT_SECRET="replace-with-32byte-random-jwt-secret"
GOTOOLCHAIN=local go run ./cmd/storagenode -port 9001 -id node-9001 -dir ./data/node-9001 -coordinator http://localhost:8080
GOTOOLCHAIN=local go run ./cmd/storagenode -port 9002 -id node-9002 -dir ./data/node-9002 -coordinator http://localhost:8080
GOTOOLCHAIN=local go run ./cmd/storagenode -port 9003 -id node-9003 -dir ./data/node-9003 -coordinator http://localhost:8080
GOTOOLCHAIN=local go run ./cmd/storagenode -port 9004 -id node-9004 -dir ./data/node-9004 -coordinator http://localhost:8080
```

**Terminal 6 — Register/Login, Upload, and Download via Client CLI or Web UI:**
```bash
# Register a new user account (always role='user') and copy the printed JWT
GOTOOLCHAIN=local go run ./cmd/client register -email alice@nexus.local -password "AlicePassword!2026"
export NEXUS_AUTH_TOKEN="<jwt-from-register-or-login>"

# Upload a file (add -pad for PURBS 1 MiB / 5 MiB fixed-size bucket padding)
GOTOOLCHAIN=local go run ./cmd/client upload -file ./sample.pdf -pad

# Download and cryptographically verify using the printed Share Token
GOTOOLCHAIN=local go run ./cmd/client download -id "nexus1.<token>" -out ./downloads

# Or launch the Zero-Build Client Web UI Portal (Login/Register, SSE Pipeline, Local Vault, Admin Dashboard)
GOTOOLCHAIN=local go run ./cmd/client -web -addr :8090
```

---

## SOLID Principles & Design Patterns Mapping (Viva Defense Reference)

Every course concept is tagged in source code with `// [SADP: ...]` comments.

| Category | Concept / Pattern | Exact Implementation Path(s) | Key Types / Details |
| :--- | :--- | :--- | :--- |
| **SOLID** | **SRP** (Single Responsibility) | `internal/coordinator/handler/handler.go`<br>`internal/coordinator/service/coordinator_service.go`<br>`internal/coordinator/repository/repository.go`<br>`internal/storagenode/store/disk_store.go`<br>`internal/crypto/stream.go` | Strictly separated HTTP controllers, business logic, SQLite persistence, disk blob store, and STREAM crypto. |
| **SOLID** | **OCP** (Open/Closed) | `internal/coordinator/replication/strategy.go`<br>`internal/crypto/factory.go` | New replication strategies (`NewStrategy`) and crypto providers (`CryptoProviderFactory.Register`) plug in without modifying existing callers. |
| **SOLID** | **LSP** (Liskov Substitution) | `internal/crypto/padding.go`<br>`internal/coordinator/repository/caching_proxy.go` | `PaddingDecorator` transparently substitutes for `StreamEncryptor`; `CachingMetadataProxy` transparently substitutes for `MetadataRepository`. |
| **SOLID** | **ISP** (Interface Segregation) | `internal/crypto/provider.go`<br>`internal/storagenode/store/disk_store.go`<br>`internal/coordinator/repository/repository.go`<br>`internal/client/resilience/http_client.go`<br>`internal/client/facade/coordinator_client.go` | Narrow interfaces: `KeyEncapsulator`, `StreamEncryptor`, `ManifestSigner`; `ChunkReader`, `ChunkWriter`, `ChunkStats`; `NodeRepository`, `FileRepository`; `ChunkFetcher`, `ChunkPusher`; `UploadCoordinator`, `DownloadCoordinator`, `StatusCoordinator`. |
| **SOLID** | **DIP** (Dependency Inversion) | `internal/coordinator/service/coordinator_service.go`<br>`internal/coordinator/service/node_client.go`<br>`internal/coordinator/handler/handler.go`<br>`internal/coordinator/replication/manager.go`<br>`internal/client/facade/nexus_facade.go` | High-level services, handlers, and facades depend on interfaces (`MetadataRepository`, `ReplicationStrategy`, `CoordinatorAPI`, `NodeClient`, `Healer`, `ChunkFetcher`) injected via constructors. |
| **Creational** | **Singleton** | `internal/coordinator/config/config.go`<br>`internal/coordinator/db/sqlite.go` | Thread-safe `sync.Once` singletons for `AppConfig` (`config.Init`/`config.Get`) and the shared SQLite `*sql.DB` pool (`db.Instance`). |
| **Creational** | **Factory Method** | `internal/crypto/factory.go` | `CryptoProviderFactory` creates configured `CryptoProvider` instances (`HybridPQCProvider`) and provides `HashID` (`H(ID)`). |
| **Creational** | **Builder** | `internal/crypto/manifest.go` | `ManifestBuilder` fluent API (`SetFileIDHash`, `SetEncryptedMeta`, `AddChunk`, `SetVersion`, `Build`) validates all fields before producing an Ed25519-signed immutable `Manifest`. |
| **Structural** | **Facade** | `internal/client/facade/nexus_facade.go` | `UploadFacade.Upload` / `UploadInput` and `DownloadFacade.Download` / `DownloadMemory` hide key derivation, metadata scrubbing, chunking, STREAM encryption, PURBS padding, manifest signing/verification, Coordinator RPCs, and direct Storage Node transfers behind one call. |
| **Structural** | **Decorator** (Crypto) | `internal/crypto/padding.go` | `PaddingDecorator` wraps any `StreamEncryptor` to apply/strip PURBS fixed-size bucket padding (1 MiB / 5 MiB) before AEAD encryption. |
| **Structural** | **Decorator** (HTTP Middleware & Log Tap) | `internal/storagenode/middleware/http_mw.go`<br>`internal/coordinator/middleware/http_mw.go`<br>`internal/observability/log_store.go` | Stackable `Chain` HTTP decorators (`Logging -> RateLimit -> Auth/RBAC`) and `storeTapHandler` decorating `slog.Handler` to feed `LogStore`. |
| **Structural** | **Proxy** | `internal/coordinator/repository/caching_proxy.go` | `CachingMetadataProxy` wraps `MetadataRepository` with a TTL cache-aside layer for hot `GetFileLocations(fileIdHash)` lookups and invalidates on writes. |
| **Behavioral** | **Strategy** | `internal/coordinator/replication/strategy.go` | Swappable `ReplicationStrategy` with `FixedReplicationStrategy` and `AdaptivePopularityStrategy` (selected via `-strategy=adaptive\|fixed`). |
| **Behavioral** | **Observer** | `internal/coordinator/events/bus.go`<br>`internal/coordinator/replication/manager.go` | In-process `EventBus` (`Subscribe`/`Publish`) emits `NodeDownEvent` and `FileHotEvent` to `ReplicationManager` to drive asynchronous self-healing and scale-up. |
| **Behavioral** | **State** | `internal/coordinator/state/file_state.go` | Explicit replica health lifecycle (`HealthyState`, `UnderReplicatedState`, `RepairingState`) enforcing `HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY` and rejecting invalid transitions. |
| **Security** | **Zero-Trust RBAC & Decorator Middleware** | `internal/protocol/auth.go`<br>`internal/coordinator/middleware/http_mw.go`<br>`internal/storagenode/middleware/http_mw.go` | Constant-time Bearer token verification (`crypto/subtle.ConstantTimeCompare`) and least-privilege role enforcement (`node` / `client` / `admin`) via `AuthMiddleware`, `RequireRole`, and route-aware Storage Node `AuthTokenMiddleware`. |
| **Architectural** | **Coordinator-Worker & Layered Modular Monolith** | `cmd/coordinator/main.go`<br>`cmd/storagenode/main.go`<br>`internal/coordinator/` | Control Plane / Data Plane separation; strict downward Coordinator layers (`Handler -> Service -> Repository -> SQLite`). |
| **Presentation** | **MVC & Zero-Knowledge Separation** | `internal/coordinator/handler/dashboard.go`<br>`internal/coordinator/handler/templates/dashboard.html`<br>`internal/client/web/server.go`<br>`internal/client/vault/store.go` | Embedded Coordinator read-only `/dashboard` (Overview, Node Chunk Inspector, Log Analytics) plus local Client Web UI (`-web -addr :8090`) & `~/.nexus/vault.json` keeping plaintext filenames/keys strictly client-side. |
| **Resilience** | **Timeout + Retry (Backoff) + Fallback** | `internal/client/resilience/http_client.go` | `ResilientChunkFetcher` applies per-attempt context deadlines, exponential-backoff retries, SHA-256 verification, and automatic fallback across live replica URLs. |
| **Observability** | **Structured JSON Logs, Correlation IDs & Log Analytics** | `internal/observability/logger.go`<br>`internal/observability/log_store.go` | `slog` JSON logger propagating shared `traceId` (`X-Trace-Id`) and `fileId` (`X-File-Id`) across Client -> Coordinator -> Storage Node, backed by a thread-safe 500-entry ring-buffer `LogStore` served at `GET /api/logs`. |

---

## Architecture Decision Records (ADRs)

- [ADR-001: Coordinator-Worker Control/Data Plane Separation over Peer-to-Peer DHT](docs/decisions/ADR-001-coordinator-worker-over-p2p.md)
- [ADR-002: Modular Monolith with Strict Layered Architecture for the Coordinator](docs/decisions/ADR-002-modular-monolith-coordinator.md)
- [ADR-003: AP-Oriented Chunk Retrieval Paired with End-to-End STREAM & Manifest Cryptographic Integrity](docs/decisions/ADR-003-cap-ap-retrieval-with-stream-integrity.md)
