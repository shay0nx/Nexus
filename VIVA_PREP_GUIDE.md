# NEXUS — CSC 4273 Viva Preparation Guide

> **Purpose:** Individual viva defense handbook (≈10–15 min oral exam alongside live demo) for **NEXUS** — a distributed, zero-knowledge, post-quantum secure file storage system in pure Go 1.24.  
> **Grounding Rule:** Every claim, pattern, table, index, and trade-off below maps directly to real, verified NEXUS source files, line numbers, structs, and functions. Open any cited file during the viva and walk through it line by line.

---

## 1. What the Examiner Is Checking (Mapped to NEXUS)

| Examiner Focus | What They Want to Hear | Exact NEXUS Evidence You Can Open Live |
| :--- | :--- | :--- |
| **Understanding (most marks)** | Explain architecture, pattern choices, data model, and trade-offs in your own words — not textbook definitions. | Coordinator Modular Monolith (`cmd/coordinator/main.go:88-184`), Control vs. Data Plane split (`docs/decisions/ADR-001-coordinator-worker-over-p2p.md`), `CachingMetadataProxy` (`internal/coordinator/repository/caching_proxy.go:21-226`), `FileState` (`internal/coordinator/state/file_state.go:29-105`), `ReplicationStrategy` (`internal/coordinator/replication/strategy.go:19-95`). |
| **Scenario Reasoning** | Reason aloud about 10× load, node failure, retries/idempotency, cold cache, hot shard, CAP trade-offs, and live feature changes. | SQLite WAL + `SetMaxOpenConns(1)` (`internal/coordinator/db/sqlite.go:47-76`), `ResilientChunkFetcher` Timeout/Retry/Fallback (`internal/client/resilience/http_client.go:111-205`), debounced `SUSPECT -> DOWN` monitor (`internal/coordinator/service/coordinator_service.go:1026-1127`), return SHA-256 verification + rebalancing (`coordinator_service.go:1201-1383`). |
| **Authenticity & Ownership** | Open any file, explain a specific line/variable, and make a small live change on the spot. | `XChaChaStream` 24-byte STREAM nonce (`internal/crypto/stream.go:40-90`), `SQLiteMetadataRepository` `WHERE file_id_hash = ? AND owner_id = ?` (`internal/coordinator/repository/repository.go:290-296`), `DiskChunkStore.Put` atomic temp+SHA-256+rename (`internal/storagenode/store/disk_store.go:120-165`). |

---

## 2. 2-Minute Walkthrough Script & Layer Flow

### Spoken 2-Minute Walkthrough (Practice Out Loud)

> "NEXUS is a zero-knowledge, post-quantum secure distributed file storage system split into three Go binaries: a **Client** (CLI + local Web UI on `:8090`), a central **Coordinator** (Control Plane on `:8080` backed by SQLite in WAL mode), and **stateless Storage Nodes** (Data Plane on `:9001–9004` plus remote Tailscale nodes).
>
> The core architectural rule is **Control Plane vs. Data Plane separation** combined with **Zero-Knowledge**: the Coordinator never sees plaintext files, original filenames, or decryption keys, and chunk bytes never flow through the Coordinator.
>
> When a user uploads a file through `UploadFacade` (`internal/client/facade/nexus_facade.go:151`), the client strips metadata (`scrubber.go`), splits the file into 256 KiB chunks, encapsulates a fresh symmetric key using **ML-KEM-768 + X25519** via `CryptoProviderFactory` (`internal/crypto/factory.go:21`), encrypts each chunk with **XChaCha20-Poly1305 STREAM** (sequential nonces + a `0x01` final-chunk flag), optionally pads chunks to PURBS buckets via `PaddingDecorator` (`internal/crypto/padding.go:20`), and signs a canonical manifest with **Ed25519** using `ManifestBuilder` (`internal/crypto/manifest.go:136`). The real filename lives only inside `encryptedMeta`.
>
> Next, the client asks the Coordinator `POST /files/allocate` for capacity-sorted target nodes, uploads the encrypted chunks **directly** to the Storage Nodes via `PUT /chunks/{hash}`, and commits only the blinded `H(ID) = SHA-256(rawID)`, signed manifest, and chunk map to `POST /files/commit`.
>
> Inside the Coordinator, we follow strict **Layered Architecture**: `Middleware Decorator` (`Logging -> RateLimit -> RequireAuth/RequireRole`) → `Handler` (`CoordinatorAPI` interface) → `CoordinatorService` (injected with `ReplicationStrategy`, `FileState`, `EventBus`, and `NodeClient`) → `CachingMetadataProxy` (10s TTL cache-aside) → `SQLiteMetadataRepository` → `SQLite Singleton`.
>
> When a Storage Node misses heartbeats past 30 seconds it becomes `SUSPECT` (preventing flapping on brief Tailscale drops); after 5 minutes it becomes `DOWN`, publishes `NodeDownEvent` on the `EventBus`, transitions affected files through the `State` machine (`HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY`), and self-heals via peer-to-peer `POST /replicate`. When the node returns, `NodeRecoveredEvent` triggers SHA-256 verification (`POST /chunks/verify`) before trimming excess replicas above `maxReplicas`. And on download, `DownloadFacade` uses `ResilientChunkFetcher` (timeout, exponential backoff, replica fallback) and verifies the Ed25519 signature, SHA-256 hash, and STREAM Poly1305 tags end to end."

### End-to-End Request Flows Across Layers

1. **Upload Flow:**  
   `cmd/client` / `internal/client/web/server.go` (`POST /api/upload` SSE) → `UploadFacade.UploadInput` (`internal/client/facade/nexus_facade.go:151`) → `CryptoProviderFactory` + `HybridKEM.Encapsulate` + `XChaChaStream` (+ optional `PaddingDecorator`) + `ManifestBuilder.Build` → Coordinator `POST /files/allocate` (`internal/coordinator/handler/handler.go:137` → `CoordinatorService.AllocateUpload` at `coordinator_service.go:344`) → Direct `PUT /chunks/{hash}` to Storage Nodes (`internal/storagenode/handler/handler.go:76` → `DiskChunkStore.Put` at `disk_store.go:120`) → Coordinator `POST /files/commit` (`CoordinatorService.CommitFile` at `coordinator_service.go:384` → `CachingMetadataProxy.SaveFile` → `SQLiteMetadataRepository.SaveFile` transaction) → Local Vault save (`internal/client/vault/store.go:89`).
2. **Download Flow:**  
   `DownloadFacade.DownloadMemory` (`internal/client/facade/nexus_facade.go:571`) → Local `HashID(rawID)` (`internal/crypto/factory.go:65`) → Coordinator `GET /files/{idHash}` (`RequireAuth` → `CoordinatorService.LookupFile` at `coordinator_service.go:515` → `CachingMetadataProxy.GetFileLocationsForOwner` at `caching_proxy.go:82` → `IncrementAccessCount` + `AdaptivePopularityStrategy.TargetReplicas` → optional `FileHotEvent`) → Client verifies Ed25519 manifest (`VerifyManifest` at `manifest.go:243`) → `ResilientChunkFetcher.FetchChunk` (`internal/client/resilience/http_client.go:111`) directly from Storage Nodes (`GET /chunks/{hash}`) with SHA-256 verification + fallback → `HybridKEM.Decapsulate` + `DecryptStream` (STREAM nonces + final flag) + unpad + decrypt `encryptedMeta`.
3. **Delete & Garbage Collection Flow:**  
   Client `DELETE /api/files/{id}` → Coordinator `DELETE /files/{idHash}` (`RequireAuth` → `CoordinatorService.DeleteFile` at `coordinator_service.go:499` → `SQLiteMetadataRepository.DeleteFileForOwner` `WHERE file_id_hash = ? AND owner_id = ?` with `ON DELETE CASCADE` on `chunk_locations` & `file_shares` → cache invalidation). On-disk blobs are reclaimed asynchronously by `RunGC` (`coordinator_service.go:912`, 15-minute grace window protecting in-flight uploads) or immediately by admin `POST /api/gc?force=true` (`handler.go:644` → `SweepOrphanChunksWithGrace(ctx, 0)` → Storage Node `POST /gc` → `DiskChunkStore.SweepOrphans` at `disk_store.go:242`).
4. **Zero-Knowledge Share-Link Flow:**  
   Owner calls `POST /files/{idHash}/shares` → `CoordinatorService.CreateFileShare` (`coordinator_service.go:534`) generates random `shareId` + `shareSecret`, stores only `SHA-256(shareSecret)` in `file_shares`. Client composes `nxs1.<shareId>.<shareSecret>.<zkPayload>` (decryption keys stay in the client token, never sent to Coordinator). Recipient downloads via `GET /shares/{shareId}` with `X-Share-Token: <shareSecret>` → `LookupSharedFile` (`coordinator_service.go:622`) checks revocation, expiry, and `subtle.ConstantTimeCompare` on `token_hash`, mints a 5-minute read-only `RoleShare` JWT (`handler.go:496-509`) for `GET /chunks/{hash}` only (`storagenode/middleware/http_mw.go:196`), and client decrypts locally.
5. **Google OAuth 2.0 + PKCE Login Flow:**  
   Browser visits `:8090/auth/google/login` → Client Web UI proxies to Coordinator `GET /auth/google/login` (`internal/auth/handler.go:45` → `GoogleOAuthProvider.StartAuth` at `oauth_google.go:65`, sets HMAC-signed `nexus_oauth_pkce` cookie with PKCE verifier & state, `Cache-Control: no-store`, 302 to Google) → Google redirects to `:8080/auth/google/callback` (`auth/handler.go:189`) → `GoogleOAuthProvider.Exchange` verifies HMAC state cookie + PKCE verifier → `Service.LoginOrRegisterOAuth` (`auth/service.go:224`) issues `HttpOnly; SameSite=Lax` `nexus_access` + `nexus_refresh` cookies (host-scoped across ports per RFC 6265) → 302 redirect to `NEXUS_WEB_UI_URL + "/"` (`:8090/`).

---

## 3. Core Decisions, Patterns & Data Justification (Problem / Alternative / Trade-off)

### A. Architectural Decisions (ADRs & System Choices)

| Decision | Exact Code / Doc Reference | Problem Solved | Alternative Considered | Trade-off Accepted |
| :--- | :--- | :--- | :--- | :--- |
| **ADR-001: Coordinator-Worker + Control/Data Plane Split** | `docs/decisions/ADR-001-coordinator-worker-over-p2p.md`, `cmd/coordinator/main.go`, `cmd/storagenode/main.go` | Routing 256 KiB–5 MiB blobs through the Coordinator creates a bandwidth bottleneck; pure P2P/DHT complicates deterministic adaptive replication and auditability. | Pure P2P DHT (Kademlia/Chord) or Coordinator-proxied uploads. | Coordinator is a single logical Control Plane SPOF (mitigated by SQLite WAL + fast restart), while Data Plane scales horizontally across Storage Nodes (including Tailscale nodes). |
| **ADR-002: Modular Monolith with Strict Layered Architecture** | `docs/decisions/ADR-002-modular-monolith-coordinator.md`, `internal/coordinator/{middleware,handler,service,repository,db}` | Keep Control Plane concerns isolated and testable without distributed 2PC overhead across `nodes`, `files`, and `chunk_locations`. | Microservices per domain (Node/File/Auth/Replication services) or flat single-package HTTP handlers. | All Coordinator modules scale together in one OS process, but ACID SQLite transactions are trivial and interfaces provide clean future extraction seams. |
| **ADR-003: AP Chunk Retrieval + End-to-End STREAM Integrity** | `docs/decisions/ADR-003-cap-ap-retrieval-with-stream-integrity.md`, `internal/client/resilience/http_client.go:111`, `internal/crypto/stream.go:57` | Any single surviving replica must serve downloads during node failures without risking silent corruption, reordering, or truncation. | CP quorum reads (`2 of 3`) on every `GET` or trusting raw TLS/HTTP 200. | Chunks must be immutable (edits require a new file/manifest) and replica counts converge eventually; read availability is maximized with zero chance of corrupted output. |
| **SQLite WAL Mode + `busy_timeout=5000` + `SetMaxOpenConns(1)`** | `internal/coordinator/db/sqlite.go:47-76` | Concurrent Storage Node heartbeats, logins, and lookups previously risked `SQLITE_BUSY` on a 1 GiB RAM Azure VM (`Standard_B2ats_v2`). | PostgreSQL server (heavy RAM footprint on 1 GiB VM) or default rollback-journal SQLite. | Single-writer serialization inside one Coordinator node (writes cannot horizontally shard yet), in exchange for zero-ops deployment and <50 MiB RAM. |
| **Stateless HS256 JWT + Rotating Opaque Refresh Tokens** | `internal/auth/jwt.go`, `internal/auth/service.go:61-172`, `internal/storagenode/middleware/http_mw.go:156-171` | Storage Nodes must verify user/share download permissions without querying the Coordinator on every chunk `GET`. | Server-side sticky sessions or per-chunk Coordinator introspection RPC. | Access tokens (15m TTL) cannot be instantaneously revoked before expiry (only refresh tokens are revoked in SQLite on logout), trading short-lived revocation delay for stateless Storage Node auth. |
| **15-Minute Background GC Grace Window + Admin `?force=true`** | `internal/coordinator/service/coordinator_service.go:912-1024`, `internal/storagenode/store/disk_store.go:242-304`, `internal/coordinator/handler/handler.go:644-677` | Deleting a file removes SQLite metadata, leaving orphan ciphertext blobs on disk; deleting immediately on background sweep could race with an in-flight upload before `POST /files/commit`. | Synchronous `DELETE /chunks/{hash}` during `DELETE /files` (blocks on offline nodes) or zero-grace background sweep (unsafe for in-flight uploads). | Orphan blobs linger up to 15m under automatic GC unless an admin explicitly triggers `POST /api/gc?force=true`. |
| **Debounced `SUSPECT (30s) -> DOWN (5m)` + Return SHA-256 Rebalancing** | `internal/coordinator/service/coordinator_service.go:1026-1383`, `internal/storagenode/store/disk_store.go:308-344` | Brief Tailscale/VM pauses caused flapping (`ONLINE`/`OFFLINE`) and unnecessary re-replication; returning nodes could hold corrupt/stale chunks if excess replicas were trimmed blindly. | Immediate `DOWN` on first missed heartbeat, or blind replica trimming on node return. | Real failures take up to `HeartbeatTimeout` (5m default, configurable via `-heartbeat-timeout`) before re-replication starts, avoiding storms during transient network blips while guaranteeing SHA-256 integrity before trimming. |

### B. SOLID Principles (Exact Code Locations)

| Principle | Where Implemented (File & Lines) | Concrete Explanation |
| :--- | :--- | :--- |
| **S — Single Responsibility (SRP)** | `internal/storagenode/store/disk_store.go:95-344` (`DiskChunkStore`), `internal/storagenode/registrar/registrar.go:34-81` (`Registrar`), `internal/auth/service.go:29` (`auth.Service`), `internal/coordinator/handler/handler.go:91` (`Handler`) | `DiskChunkStore` only persists/verifies content-addressed blobs; `Registrar` only manages registration/heartbeats; `Handler` only translates HTTP JSON and never runs SQL; `auth.Service` owns user/token lifecycle separately from `CoordinatorService`. |
| **O — Open/Closed (OCP)** | `internal/coordinator/replication/strategy.go:19-95` (`ReplicationStrategy`), `internal/crypto/factory.go:21-54` (`CryptoProviderFactory.Register`) | Adding a new replication policy (e.g., geo-aware) or crypto suite requires registering a new implementation without modifying `CoordinatorService` or `UploadFacade`. |
| **L — Liskov Substitution (LSP)** | `internal/crypto/padding.go:20-110` (`PaddingDecorator` implements `StreamEncryptor`), `internal/coordinator/repository/caching_proxy.go:21-35` (`CachingMetadataProxy` implements `MetadataRepository`), `internal/coordinator/replication/strategy.go:26-75` | `PaddingDecorator` is a drop-in substitute for `XChaChaStream`; `CachingMetadataProxy` is a drop-in substitute for `SQLiteMetadataRepository`; `FixedReplicationStrategy` and `AdaptivePopularityStrategy` are interchangeable without breaking caller invariants. |
| **I — Interface Segregation (ISP)** | `internal/storagenode/store/disk_store.go:48-87` (`ChunkReader`, `ChunkWriter`, `ChunkStats`, `ChunkGarbageCollector`, `ChunkVerifier`), `internal/coordinator/repository/repository.go:24-66` (`NodeRepository`, `FileRepository`, `ShareRepository`), `internal/coordinator/service/node_client.go:20-38` (`NodeClient`, `NodeGCClient`, `NodeMaintenanceClient`), `internal/crypto/provider.go:128-151` | `Registrar` depends only on `store.ChunkStats` (`Count`, `FreeBytes`), never `Put`/`Delete`; unit tests mocking `NodeClient` don't have to implement `SweepGC` or `VerifyChunks` unless needed. |
| **D — Dependency Inversion (DIP)** | `internal/coordinator/service/coordinator_service.go:169` (`service.New`), `internal/coordinator/handler/handler.go:39-101` (`CoordinatorAPI`), `internal/coordinator/replication/manager.go:16` (`Healer`), `internal/client/facade/nexus_facade.go:102,551` | High-level `CoordinatorService` depends on `MetadataRepository`, `ReplicationStrategy`, `events.Publisher`, and `NodeClient` interfaces injected in `cmd/coordinator/main.go:127-148`; `handler` depends only on `CoordinatorAPI`. |

### C. GoF & Resilience Design Patterns (Problem / Alternative / Trade-off)

| Category | Pattern | Exact File, Lines & Symbols | Problem Solved | Without Pattern / Alternative | Trade-off |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Creational** | **Factory Method / Registry** | `internal/crypto/factory.go:21-54` (`CryptoProviderFactory`, `Create`, `Register`) | Centralize algorithm selection (`hybrid-mlkem768-x25519-xchacha20`) so clients can upgrade PQC suites without touching facade code. | Hardcoded `HybridPQCProvider{}` struct literals scattered across upload/download code. | Small indirection & map lookup; requires registering algorithms at boot. |
| **Creational** | **Builder** | `internal/crypto/manifest.go:136-240` (`ManifestBuilder.SetVersion/SetFileIDHash/SetEncryptedMeta/AddChunk/Build`) | A `Manifest` must be canonical, sequentially indexed (`0..N-1`), validated, and Ed25519-signed atomically — partial or unsigned manifests must be unconstructible. | Direct struct literal construction where callers could forget canonicalization or signing. | Slightly more verbose construction code, guaranteeing immutable signed manifests. |
| **Creational** | **Singleton** | `internal/coordinator/db/sqlite.go:28-33` (`db.Instance`), `internal/coordinator/config/config.go:59-75` (`config.Init/Get`) | Guarantee exactly one SQLite `*sql.DB` pool (`MaxOpenConns(1)`) and one `AppConfig` per process via `sync.Once`. | Creating multiple `*sql.DB` handles across packages (causes `SQLITE_BUSY` locks). | Global state hurts unit tests — mitigated by keeping `db.Open(":memory:")` for tests and injecting config values into `service.New` (preserving DIP). |
| **Structural** | **Facade** | `internal/client/facade/nexus_facade.go:93-151,543-721` (`UploadFacade`, `DownloadFacade`) | Hide 9-step crypto/chunking/signing/allocation/upload/commit pipeline behind single `Upload()` / `Download()` calls shared by CLI and Web UI. | Duplicating multi-step crypto + HTTP orchestration inside both `cmd/client/main.go` and `internal/client/web/server.go` (Fat Controller anti-pattern). | Facade becomes a coordination hub with several injected collaborators (kept clean via narrow interfaces). |
| **Structural** | **Proxy (Cache-Aside + TTL)** | `internal/coordinator/repository/caching_proxy.go:21-226` (`CachingMetadataProxy`) | Hot `GetFileLocations` reads execute a `JOIN` across `files`, `chunk_locations`, and `nodes`; caching with a 10s TTL cuts SQLite read contention transparently. | Putting `map[string]cacheEntry` and `sync.RWMutex` directly inside `CoordinatorService` (violates SRP). | Up to 10s staleness on non-liveness fields (`FreeBytes`); single-process memory only (not shared across multi-Coordinator replicas). |
| **Structural** | **Decorator** | `internal/crypto/padding.go:20-110` (`PaddingDecorator`), `internal/coordinator/middleware/http_mw.go:30-269`, `internal/storagenode/middleware/http_mw.go:27-263`, `internal/observability/log_store.go:219-335` (`storeTapHandler`) | Dynamically compose PURBS padding over `StreamEncryptor`, stack HTTP cross-cutting concerns (`Logging -> RateLimit -> Auth -> RBAC`), and tap `slog.Handler` into the ring-buffer `LogStore`. | Subclass/struct explosion (`PaddedXChaCha`, `UnpaddedXChaCha`) or copy-pasting auth/logging into every HTTP handler. | Call stack depth increases; middleware ordering matters (`Logging` must wrap `RateLimit` and `Auth` so `429`/`401` responses are logged). |
| **Behavioural** | **Strategy** | `internal/coordinator/replication/strategy.go:19-95` (`ReplicationStrategy`, `FixedReplicationStrategy`, `AdaptivePopularityStrategy`) | Switch replication policy (`-strategy=adaptive\|fixed`) at startup/runtime without conditionals inside `CoordinatorService`. | `if cfg.Strategy == "adaptive" { ... } else { ... }` branching inside `AllocateUpload` and `LookupFile` (violates OCP). | Extra interface type; all strategies share the same signature (`accessCount, currentHealthy, min, max`). |
| **Behavioural** | **State** | `internal/coordinator/state/file_state.go:29-105` (`FileState`, `HealthyState`, `UnderReplicatedState`, `RepairingState`) | Enforce legal file health transitions (`HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY`) and reject illegal jumps (e.g., `HEALTHY -> REPAIRING` returns `ErrInvalidTransition`). | Raw string assignments (`rec.HealthState = "REPAIRING"`) with scattered `switch` statements that allow illegal state corruption. | More boilerplate types (3 stateless structs) for a 3-state machine, justified by strict transition safety. |
| **Behavioural** | **Observer (EventBus)** | `internal/coordinator/events/bus.go:18-135` (`EventBus`), `internal/coordinator/replication/manager.go:26-109` (`Manager`) | Move slow network self-healing (`NodeDownEvent`, `NodeRecoveredEvent`, `FileHotEvent`) off the HTTP request and heartbeat monitor paths via an async worker channel (`jobs chan events.Event`, buffer 256). | Calling `repairFile()` synchronously inside `LookupFile()` or `Heartbeat()` (blocks client downloads & node heartbeats for seconds). | In-process channel is not durable across crashes — mitigated by `monitorTick`'s periodic DB reconciliation loop (`coordinator_service.go:1084-1127`). |
| **Resilience** | **Timeout + Retry w/ Exp. Backoff + Fallback** | `internal/client/resilience/http_client.go:68-265` (`ResilientChunkFetcher`) | Survive slow/crashed/tampered Storage Nodes automatically on chunk download (`2s` per-attempt timeout, up to 2 retries with exponential backoff + jitter, automatic fallback to next replica URL, SHA-256 verification per attempt). | Single `http.Get(urls[0])` failing immediately on a transient blip or one dead node. | Worst-case latency on a dead node is bounded by `(attempts * timeout) + backoff` before falling back to replica 2. |

---

## 4. Data Layer, Security & Observability Reference

### SQLite Schema & Indexes (`internal/coordinator/db/sqlite.go:85-157`)

| Table | Primary Key / Foreign Keys | Purpose |
| :--- | :--- | :--- |
| `users` | PK `id`; `UNIQUE(email)`; `CHECK(role IN ('user','admin'))` | Multi-user accounts (Argon2id `password_hash`, optional `oauth_provider`/`oauth_sub`, `role`). |
| `refresh_tokens` | PK `token_hash`; FK `user_id -> users(id) ON DELETE CASCADE` | SHA-256 hashed opaque refresh tokens for rotation & logout revocation. |
| `nodes` | PK `node_id` | Registered Storage Nodes (`address`, `free_bytes`, `chunk_count`, `status` = `UP`/`SUSPECT`/`DOWN`, `last_heartbeat`). |
| `files` | PK `file_id_hash`; FK `owner_id -> users(id)` | Blinded file records (`H(ID)`, `manifest_json`, `access_count`, `health_state`, `target_replicas`). Zero plaintext. |
| `chunk_locations` | Composite PK `(file_id_hash, chunk_index, node_id)`; FKs to `files` (`ON DELETE CASCADE`) & `nodes` | Maps each encrypted chunk to Storage Nodes holding a replica, plus `is_recovery` flag (`0`/`1`). |
| `file_shares` | PK `id`; FKs `file_id_hash -> files` (`ON DELETE CASCADE`), `created_by -> users(id)` | Revocable, optionally expiring share grants storing `SHA-256(shareSecret)` in `token_hash`. |

**All 10 Explicit Indexes (`sqlite.go:145-157`) & Their Write Cost:**
1. `idx_users_oauth` (`UNIQUE` partial index on `users(oauth_provider, oauth_sub) WHERE ...`) — O(log N) OAuth login lookup without colliding on `NULL` password-only users.
2. `idx_refresh_tokens_user` (`refresh_tokens(user_id)`) — fast revoke-all-sessions on logout/compromise.
3. `idx_files_owner` (`files(owner_id)`) — accelerates `GET /files` (`WHERE owner_id = ?`).
4. `idx_files_created_at` (`files(created_at)`) — accelerates `ORDER BY created_at` in `ListFiles`.
5. `idx_chunk_locations_file` (`chunk_locations(file_id_hash)`) — accelerates `GetFileLocations` join and `DELETE` cascade.
6. `idx_chunk_locations_node` (`chunk_locations(node_id)`) — accelerates `FilesOnNode`, `ChunksOnNode` (GC, node failure, return integrity check).
7. `idx_chunk_locations_hash` (`chunk_locations(chunk_hash)`) — accelerates `CountChunkRefsOnNode` during excess replica trimming.
8. `idx_nodes_status_free` (`nodes(status, free_bytes DESC)`) — aligns with capacity-sorted live node selection.
9. `idx_file_shares_owner` (`file_shares(created_by)`) — accelerates owner share listing/revocation checks.
10. `idx_file_shares_file` (`file_shares(file_id_hash)`) — accelerates `GET /files/{idHash}/shares` and cascade deletes.

*Write cost:* Each `INSERT`/`UPDATE`/`DELETE` updates the corresponding B-tree index pages and adds WAL bytes. For NEXUS, Control Plane metadata writes are small and infrequent compared to reads and Data Plane chunk traffic, so the B-tree write overhead is negligible while read/failover/GC queries avoid full table scans.

### Cache-Aside & Invalidation (`internal/coordinator/repository/caching_proxy.go:52-200`)
- **What is cached:** `GetFileLocations(fileIDHash)` and `GetFileLocationsForOwner(fileIDHash, ownerID)` (TTL = `10s`, defensive deep-copy via `cloneFileLocations` so callers cannot mutate cached slices/maps).
- **Owner isolation on cache hit:** Line `90`: `if entry.val.File.OwnerID != ownerID { return model.FileLocations{}, model.ErrNotFound }` — prevents cache-based cross-tenant data leaks.
- **Exact invalidation rules:**
  - Single-key invalidation (`invalidateOne(fileIDHash)`): `SaveFile`, `DeleteFileForOwner`, `UpdateFileHealth`, `UpdateTargetReplicas`, `AddChunkLocation`, `RemoveChunkLocation`.
  - Full-cache invalidation (`invalidateAll()`): `SetNodeStatus`, `UpsertNode` (because node status/address is embedded in every cached `FileLocations` snapshot).
  - Deliberately **not** invalidated: `IncrementAccessCount` (runs on every lookup; caller uses returned fresh count directly) and `UpdateHeartbeat` (frequent every 3s; `LookupFile` overlays fresh node liveness from `ListNodes` at `coordinator_service.go:650-677` so cached `LastHeartbeat` never causes false "no live replica" errors!).

### Security (Zero-Trust Basics)
- **Authentication:** Argon2id (`time=2, memory=64 MiB, threads=4`, `internal/auth/password.go`), HS256 JWT (`internal/auth/jwt.go`, 15m TTL, `HttpOnly; SameSite=Lax` cookie or `Authorization: Bearer`), rotating SHA-256-hashed refresh tokens (7d TTL), optional Google OAuth 2.0 + PKCE (`internal/auth/oauth_google.go`), and constant-time `crypto/subtle.ConstantTimeCompare` for `NEXUS_NODE_TOKEN` (`internal/protocol/auth.go:125`) and share secrets (`coordinator_service.go:639`).
- **3 Middleware Boundaries (`internal/coordinator/handler/handler.go:120-161`):**
  1. `RequireNodeToken` (`middleware/http_mw.go:232`): `POST /nodes/register`, `POST /nodes/heartbeat` (and on Storage Nodes: `POST /replicate`, `POST /chunks/verify`, `DELETE /chunks/{hash}`).
  2. `RequireAuth` (`middleware/http_mw.go:201`): `/files`, `/files/{idHash}`, `/files/{idHash}/shares`, `/shares/{shareId}`, `/auth/me`.
  3. `RequireAuth` → `RequireRole("admin")` (`middleware/http_mw.go:269`): `/dashboard`, `/status`, `/api/logs`, `/api/nodes`, `/api/nodes/{id}/chunks`, `/api/health`, `/api/gc`.
- **Strict Per-Owner SQL Isolation:** Every file read/delete/share-create query filters `WHERE file_id_hash = ? AND owner_id = ?` (`repository.go:294, 489`). Even an `admin` requesting another user's file receives **`404 Not Found`** (never `403`), preventing file-existence oracle leaks.
- **Input Validation:** Strict 64-char lowercase hex SHA-256 check (`ValidHash` at `disk_store.go:33` and `coordinator_service.go:1509` prevents path traversal `../`), `http.MaxBytesReader` body caps (`16 KiB` auth, `64 KiB` control, `16 MiB` commit/GC, `8 MiB` chunk), email/password length checks, URL scheme validation (`http`/`https`), and `authCredentialsRequest` omits `role` (`auth/handler.go:52`) so users can never self-assign `admin`.
- **Secrets Out of Code:** Read strictly from env vars (`NEXUS_JWT_SECRET`, `NEXUS_NODE_TOKEN`, `NEXUS_BOOTSTRAP_ADMIN_EMAIL/PASSWORD`, `GOOGLE_CLIENT_ID/SECRET/REDIRECT_URL`, `NEXUS_WEB_UI_URL`), generated with `openssl rand` into `chmod 600` `.env` by `setup.sh:29-39`.

### Observability & Robustness
- **Structured JSON Logging & Correlation IDs:** `internal/observability/logger.go` (`slog.NewJSONHandler`) attaches `service`, `traceId` (`X-Trace-Id` propagated across Client → Coordinator → Storage Nodes), and `fileId` (`H(ID)` only — never plaintext filenames or keys).
- **In-Memory Log Analytics Ring Buffer:** `internal/observability/log_store.go:62` (`LogStore`, capacity 500) tapped via `storeTapHandler` Decorator; queried by `GET /api/logs?level=&failed=true&traceId=&q=` returning `{ stats: { total, errors, errorRate, avgLatencyMs }, entries }`.
- **Health Checks:** Coordinator `GET /health` (public liveness) & `GET /api/health` (admin cluster summary), Storage Node `GET /health` (`diskFree` + `chunkCount`, `storagenode/handler/handler.go:371`).
- **Consistent Error Handling:** All handlers return JSON `protocol.ErrorResponse{"error": "..."}` (`coordinator/handler/handler.go:689-705`, `storagenode/handler/handler.go:75-152`); internal errors are logged server-side and return generic `"internal server error"` — zero stack traces or SQL strings leak to clients.

---

## 5. The Three Question Types (NEXUS-Specific Answers)

### Type 1 — Analytical (Why / How / Compare)
- **Q: Why did you choose a Modular Monolith for the Coordinator instead of microservices?**  
  *A:* Per `ADR-002`, `CommitFile`, `HandleNodeDown`, and `HandleNodeRecovered` update `nodes`, `files`, and `chunk_locations` atomically inside one SQLite WAL database. Splitting them into microservices would introduce network hops and distributed 2PC hazards with zero scaling benefit when the Control Plane only handles kilobyte-sized metadata. Meanwhile, the Data Plane *is* distributed across stateless Storage Nodes.
- **Q: What would change if you removed `CachingMetadataProxy`?**  
  *A:* Nothing in `CoordinatorService` or `Handler` would break (because of DIP/LSP — `main.go:128` just passes `baseRepo` instead of `repo`), but every `GET /files/{idHash}` would hit SQLite's 3-table `JOIN` on `chunk_locations` + `nodes`, increasing read latency and lock contention under hot-file traffic.
- **Q: Why `State` pattern vs. `Strategy` pattern (classic Week 5 exam question)?**  
  *A:* Both use interface polymorphism, but **Strategy** (`ReplicationStrategy` at `replication/strategy.go:19`) is chosen *externally* by configuration (`-strategy=adaptive|fixed`) and algorithms don't know about each other. **State** (`FileState` at `state/file_state.go:29`) models an internal lifecycle where each state knows its valid successor states and explicitly rejects illegal jumps (`HealthyState.StartRepair()` returns `ErrInvalidTransition`).

### Type 2 — Scenario (What-If)
- **Q: Traffic jumps 10× at peak — what breaks first, and what do you do?**  
  *A:* (1) Coordinator SQLite write serialization (`SetMaxOpenConns(1)` in `sqlite.go:57`) breaks first under concurrent heartbeats + `IncrementAccessCount` + `CommitFile` writes. *Fix:* batch/debounce `access_count` increments in memory, or swap `SQLiteMetadataRepository` for a PostgreSQL repository behind the existing `MetadataRepository` interface. (2) Single-process `TokenBucket` rate limiter (`500 RPS`) and in-memory `CachingMetadataProxy` are local; horizontal scaling requires moving rate limits & cache to Redis and running stateless Coordinator replicas behind a load balancer.
- **Q: A Storage Node goes down mid-download — how does NEXUS behave?**  
  *A:* On the Client, `ResilientChunkFetcher.FetchChunk` (`http_client.go:111`) hits its 2s per-request timeout, retries with exponential backoff, and automatically falls back to the next healthy replica URL — the user still gets their decrypted file seamlessly. On the Coordinator, after `SuspectTimeout` (30s) the node becomes `SUSPECT` (excluded from new upload placements via `isHealthyForPlacement`), and after `HeartbeatTimeout` (5m) it becomes `DOWN`, publishes `NodeDownEvent`, and `ReplicationManager` self-heals affected chunks onto surviving nodes with sufficient `freeBytes`.
- **Q: We add a new requirement right now — e.g., per-user storage quota — where does it fit?**  
  *A:* Add `quota_bytes` to `users` in `sqlite.go`, expose a `GetUserUsedBytes(ownerID)` method on `FileRepository` (`repository.go`), enforce the check inside `CoordinatorService.AllocateUpload` / `CommitFile` (`coordinator_service.go`), and map `ErrQuotaExceeded` to `413` / `403` in `handler.go:writeError`. Zero changes to `storagenode` or `crypto`.

### Type 3 — Authenticity (Code Walkthrough & Live-Change Readiness)
**Key files to be ready to open and explain line-by-line:**
1. `internal/crypto/stream.go:40-90` — Why is the 24-byte XChaCha20-Poly1305 nonce constructed as `baseNonce[15] || uint64_be(index) || finalFlag` (`0x00` vs `0x01`)? *Because binding `index` prevents chunk reordering/duplication, and binding `0x01` on the last chunk prevents truncation attacks.*
2. `internal/coordinator/service/coordinator_service.go:650-690` — Why does `buildChunkViews` call `s.repo.ListNodes(ctx)` and overlay `freshNodes` onto `locs.Chunks`? *Because `locs` may come from `CachingMetadataProxy` (up to 10s old) where `LastHeartbeat` is stale; overlaying fresh node heartbeats prevents false "no live replica URLs available for chunk 0" errors.*
3. `internal/storagenode/store/disk_store.go:120-165` — Why write to `.tmp-*`, `Sync()`, verify SHA-256, and `os.Rename()`? *Prevents partial/corrupt files from ever appearing at `<dir>/<hash>` if the node crashes or an attacker sends mismatched bytes.*

**Small live-change exercises to expect:**
- *Add a 3rd replication strategy* (e.g., `MaxReplicationStrategy` returning `maxReplicas` in `strategy.go` + 1 case in `NewStrategy`).
- *Change `CachingMetadataProxy` TTL or add a new invalidated method* (`caching_proxy.go`).
- *Add a new field to `/api/health`* (`coordinator/handler/handler.go:167-190`).

---

## 6. Generic Question Bank — Areas A–H (Complete NEXUS Answers)

### A · Architecture & Modular Design
- **"Why these layers, and what belongs in each?"**  
  `Middleware` (cross-cutting HTTP concerns: trace IDs, logging, rate limiting, JWT/token verification) → `Handler` (`internal/coordinator/handler/handler.go`: JSON decoding, `MaxBytesReader`, HTTP status mapping, read-only embedded `/dashboard` MVC view) → `Service` (`internal/coordinator/service/coordinator_service.go`: placement, manifest verification, popularity scaling, state transitions, debounced monitor, GC, return rebalancing) → `Repository` (`internal/coordinator/repository/`: `CachingMetadataProxy` + `SQLiteMetadataRepository` SQL queries) → `DB` (`internal/coordinator/db/sqlite.go`: connection pool + schema migrations).
- **"What breaks if a controller talks straight to the database?"**  
  Business invariants (manifest Ed25519 verification, `FileState` transitions, cache invalidation, `EventBus` publishing, owner isolation checks) get duplicated or bypassed across endpoints, and unit-testing HTTP handlers requires a real SQLite DB instead of injecting `stubCoordinatorAPI` (`handler_test.go:24`).
- **"Point to one place where a SOLID principle shows up — which one and how?"**  
  ISP + DIP in `internal/storagenode/store/disk_store.go:48-87` and `internal/storagenode/registrar/registrar.go:57`: `Registrar` only takes `store.ChunkStats` (`Count`, `FreeBytes`), never `ChunkWriter`, so the heartbeat goroutine physically cannot mutate chunks on disk.

### B · Design Patterns
- **"Which pattern is this, and what real problem did it solve in your feature?"**  
  Example: **Proxy (`CachingMetadataProxy`, `caching_proxy.go:21`)** solves hot-read SQLite `JOIN` latency on `GetFileLocations` while transparently preserving strict `owner_id` isolation and invalidating on metadata/node mutations.
- **"Show what this code would look like without the pattern."**  
  Without `FileState` (`state/file_state.go:29`), `repairFile` and `HandleNodeDown` would assign raw strings (`"REPAIRING"`, `"HEALTHY"`) with ad-hoc `if` checks; a bug jumping `HEALTHY -> REPAIRING` or `UNDER_REPLICATED -> HEALTHY` without running repair would silently corrupt cluster health reporting.
- **"If the requirement changed to `<X>` (e.g., geo-replicated placement or a new PQC cipher), how does your pattern help (or not)?"**  
  `CryptoProviderFactory` (`factory.go:37`) and `ReplicationStrategy` (`strategy.go:19`) let us add a new cipher (e.g., ML-KEM-1024) or replica-count policy with zero edits to `UploadFacade` or `CoordinatorService`. However, geo-aware *node selection* would require extracting a `PlacementStrategy` interface from `liveNodesByCapacity` (`coordinator_service.go:228`) because `ReplicationStrategy` only decides *how many* replicas, not *which* nodes.

### C · Data Layer & Performance
- **"Why did you index these columns? What does that index cost you?"**  
  We added 10 indexes in `sqlite.go:145-157` matching every `WHERE`/`JOIN`/`ORDER BY` clause (`files(owner_id)`, `chunk_locations(file_id_hash)`, `chunk_locations(node_id)`, `chunk_locations(chunk_hash)`, `nodes(status, free_bytes DESC)`, `file_shares(created_by)`, `file_shares(file_id_hash)`, etc.). Cost: extra disk space and B-tree maintenance on `INSERT`/`DELETE`/`UPDATE` — an easy trade-off because Control Plane metadata rows are tiny and read-heavy.
- **"What do you cache, and exactly when do you invalidate it?"**  
  `CachingMetadataProxy` (`caching_proxy.go:52-180`) caches `model.FileLocations` keyed by `fileIDHash` for `10s`. We invalidate the single key on `SaveFile`, `DeleteFileForOwner`, `UpdateFileHealth`, `UpdateTargetReplicas`, `AddChunkLocation`, and `RemoveChunkLocation`, and invalidate all keys on `SetNodeStatus` and `UpsertNode`.
- **"What happens on a cache miss, and what happens if the cache serves stale data?"**  
  On a miss, `CachingMetadataProxy` increments `misses`, queries `SQLiteMetadataRepository.GetFileLocations`, deep-copies the result into `entries[fileIDHash]`, and returns a defensive copy. If cached data is slightly stale (up to 10s for `FreeBytes` or a newly added chunk), `LookupFile` overlays fresh node liveness from `ListNodes`, and if a returned node URL just went down, `ResilientChunkFetcher` falls back to another replica automatically.

### D · Distributed & Resilience
- **"Why is this work done asynchronously? What happens if the worker crashes mid-job?"**  
  Re-replication (`NodeDownEvent`), popularity scale-up (`FileHotEvent`), and return integrity rebalancing (`NodeRecoveredEvent`) involve multi-megabyte HTTP transfers across Storage Nodes; running them on `EventBus` → `ReplicationManager` (`replication/manager.go:48`) keeps HTTP handlers and heartbeats fast. If the Coordinator crashes mid-repair, the file stays `UNDER_REPLICATED` or `REPAIRING` in SQLite, and on restart `monitorTick` (`coordinator_service.go:1084-1127`) scans SQLite and resumes repair automatically.
- **"How does your circuit breaker / retry behave while the dependency is down?"**  
  `ResilientChunkFetcher.FetchChunk` (`internal/client/resilience/http_client.go:111-205`) enforces a `2s` context timeout per attempt, retries transient `5xx`/network errors up to 2 times with exponential backoff + jitter (never retrying `4xx` except `429`), and immediately falls back to the next replica URL in the list. (Candid limitation: we do not yet maintain a stateful half-open Circuit Breaker across separate requests — see Section 8.)
- **"Show what a duplicate/retried request does — why is this operation idempotent?"**  
  (1) `PUT /chunks/{hash}` (`disk_store.go:120-165`) is content-addressed by SHA-256 and atomically renames over the same path — retrying writes identical bytes.  
  (2) `POST /replicate` (`storagenode/handler/handler.go:173-187`) checks `store.Has(hash)` first and returns `200 {"status":"already_present"}`.  
  (3) `UpsertNode` (`repository.go:86`), `SaveFile` (`repository.go:238`), and `AddChunkLocation` (`repository.go:530`, `ON CONFLICT DO NOTHING`) are SQL upserts.  
  (4) `BootstrapAdmin` (`auth/service.go:179`) checks if the email exists before inserting.

### E · Scalability & CAP
- **"Can you run two instances of this service? What state would break?"**  
  **Storage Nodes:** Yes — 100% stateless HTTP workers (`DiskChunkStore` holds only content-addressed blobs; JWT verification is stateless via shared `NEXUS_JWT_SECRET`). You can run 4 or 40 behind no shared state.  
  **Coordinator:** Not yet without changes — running 2 Coordinators would break (a) local SQLite file locking, (b) per-process in-memory `CachingMetadataProxy`, `LogStore`, `TokenBucket`, `EventBus`, and `repairing sync.Map`, and (c) duplicate background `RunMonitor`/`RunGC` loops competing to replicate/sweep. Fixing this requires PostgreSQL + Redis + leader election (e.g., advisory locks).
- **"How would you shard this table — what is the shard key, and what gets harder?"**  
  Shard `files` and `chunk_locations` by `file_id_hash` (uniform 256-bit SHA-256 distribution avoids hot partitions) or by `owner_id` (co-locates a user's file list on one shard). What gets harder: if sharded by `file_id_hash`, `GET /files` (`WHERE owner_id = ?`) and `ChunksOnNode` (`WHERE node_id = ?`) become cross-shard scatter-gather queries; if sharded by `owner_id`, a power user can create a hot shard.
- **"For this data, did you pick consistency or availability, and why (CAP)?"**  
  We split CAP by plane: **Metadata (Control Plane)** favors **CP** via single-writer ACID SQLite transactions (owner isolation, share revocation, and manifest commits must be strongly consistent). **Chunk Retrieval (Data Plane)** favors **AP** (`ADR-003`): any single reachable replica serves `GET /chunks/{hash}` without quorum, and end-to-end Ed25519 + SHA-256 + XChaCha20-Poly1305 STREAM cryptography guarantees safety without sacrificing availability.

### F · Security (Zero-Trust Basics)
- **"How do you verify a request, and what stops one user reading another's data?"**  
  Every protected Coordinator route runs `RequireAuth` (`coordinator/middleware/http_mw.go:201`) verifying the HS256 JWT signature and expiry, then injects `Claims` (`sub`, `role`) into `r.Context()`. File handlers extract `ownerID := auth.UserIDFromContext(r.Context())` and execute `WHERE file_id_hash = ? AND owner_id = ?` (`repository.go:294, 489`) — returning `404 Not Found` even for `admin`. On top of that, even if someone stole SQLite + all Storage Node disks, Zero-Knowledge encryption means they only see random ciphertext without the client's `rawID` + hybrid KEM keys.
- **"Where do secrets live, and what happens with malicious input?"**  
  Secrets live in environment variables (`NEXUS_JWT_SECRET`, `NEXUS_NODE_TOKEN`, `GOOGLE_CLIENT_SECRET`, loaded via `setup.sh` from `chmod 600 ~/.nexus/.env`), never hardcoded in source. Malicious input is rejected at the boundary: `ValidHash` blocks path traversal (`../`), `http.MaxBytesReader` blocks memory exhaustion, parameterized SQL (`?`) prevents SQL injection, `authCredentialsRequest` ignores client-supplied `role` fields, and `escapeHtml` prevents XSS in both UIs.

### G · Observability & Robustness
- **"A request fails in production — how would you find out why?"**  
  Grab the `X-Trace-Id` response header (or click the failed request in the Admin **Log Analytics** tab with **"Failed Requests Only"** enabled, `GET /api/logs?failed=true&traceId=<id>`). That single `traceId` correlates the Client Web UI, Coordinator HTTP middleware, `CoordinatorService`, and Storage Node `PUT`/`GET`/`POST /replicate` JSON log lines (`observability/logger.go:85`).
- **"What do you log, and why not log everything?"**  
  We log structured metadata: `timestamp`, `level`, `service`, `msg`, `traceId`, `fileId` (blinded `H(ID)`), `nodeId`, `method`, `path`, `status`, `latencyMs`, and error strings. We deliberately **never** log plaintext filenames, file contents, passwords, JWTs, `NEXUS_NODE_TOKEN`, or share secrets — logging everything would violate Zero-Knowledge, leak credentials into stdout/`LogStore`, and blow up disk I/O.

### H · Decisions & Documentation (ADRs)
- **"Walk me through one ADR — what forced the decision and what did you give up?"**  
  Walk through `ADR-003` (`docs/decisions/ADR-003-cap-ap-retrieval-with-stream-integrity.md`): Storage Nodes are untrusted and can crash or suffer bit-rot; CP quorum reads would hurt tail latency and availability. We chose AP single-replica retrieval + 3-layer client crypto verification (Ed25519 manifest + SHA-256 hash + XChaCha20-Poly1305 STREAM), giving up in-place file mutation (chunks are immutable) and immediate replica convergence (self-healing is eventual).
- **"What would you do differently with two more weeks?"**  
  See Section 8 below — concrete engineering roadmap.

---

## 7. Scenario Curveballs (Reasoned Out Loud)

1. **Peak load is 10× normal — identify the first bottleneck and your fix.**  
   *Reasoning:* Data Plane chunk transfers scale across Storage Nodes, so the **Coordinator's SQLite single-writer lock (`SetMaxOpenConns(1)`)** is the first bottleneck as heartbeats (every 3s × N nodes) contend with `IncrementAccessCount` (every download) and `CommitFile`. *Fix:* (a) Buffer `access_count` deltas in memory and flush every 5s in one transaction; (b) raise `CachingMetadataProxy` TTL or move to Redis; (c) swap `SQLiteMetadataRepository` for a PostgreSQL implementation behind `MetadataRepository` with read replicas.
2. **A third-party / downstream service times out — what does the user see?**  
   *Storage Node timeout during download:* `ResilientChunkFetcher` (`http_client.go:111`) times out after `2s`, retries with backoff, and falls back to another healthy replica — the user sees slightly higher latency (~2–4s) and still gets the file. If *all* replicas fail, the Web UI returns `422` (`ErrAllReplicasFailed`) with a clean JSON error message (no stack trace).  
   *Google OAuth timeout during login:* `GoogleOAuthProvider.httpProxy` times out at `10s` (`oauth_google.go:49`), returning a clean error while password login (`POST /auth/login`) remains unaffected.
3. **A critical request is sent twice — does anything double-apply?**  
   *Upload chunk (`PUT /chunks/{hash}`):* Content-addressed atomic rename — idempotent.  
   *Replication (`POST /replicate`):* Checks `Has(hash)` first → returns `already_present` — idempotent.  
   *Commit (`POST /files/commit`):* `ON CONFLICT(file_id_hash) DO UPDATE ... WHERE files.owner_id = excluded.owner_id` + `DELETE`/`INSERT OR IGNORE` inside one SQLite transaction — idempotent for the owner and safe against hijacking by another user.  
   *Refresh token (`POST /auth/refresh`):* Deliberately **non-idempotent** (single-use rotation in `auth/service.go:126-158`) so replaying a stolen refresh token fails with `401`.
4. **The cache restarts cold / a read replica lags — what is the effect?**  
   *Cold cache (`CachingMetadataProxy`):* After Coordinator restart, `entries` map is empty; first lookup for each `fileIDHash` misses (`misses++`), queries SQLite (~1 ms with `idx_chunk_locations_file`), and repopulates the 10s TTL cache. No correctness impact, just a brief latency bump.  
   *Lagging read replica (if PostgreSQL read replicas were added):* A user who just uploaded or deleted a file might briefly get `404` on immediate download or see a deleted file in `GET /files`. *Fix:* route read-after-write requests (or `CommitFile` → `LookupFile`) to the primary DB.
5. **One shard gets most of the traffic (hot shard) — how would you rebalance?**  
   In NEXUS's Data Plane, a viral file hits the 2 Storage Nodes holding its chunks. **`AdaptivePopularityStrategy`** (`replication/strategy.go:40-75`) detects `access_count` crossing `hotThresholds` (e.g., `2, 5`), publishes `FileHotEvent`, and automatically replicates the hot chunks onto additional Storage Nodes (`minReplicas -> maxReplicas`) so client reads fan out across more nodes. If we sharded the Coordinator DB, hashing by `file_id_hash` (SHA-256) distributes keys uniformly; a single hot key is absorbed by `CachingMetadataProxy` (or Redis) in front of the shard.
6. **"This data must never be lost" vs. "this must always be available" — how do your choices differ?**  
   *Never lost (durability/consistency):* `DiskChunkStore.Put` calls `tmp.Sync()` (`fsync`) before atomic `os.Rename()`, SQLite runs in WAL mode with foreign keys and explicit transactions, and `CoordinatorService` refuses to mark a file `HEALTHY` or trim excess replicas until `online_replicas >= min_replicas` AND returning nodes pass SHA-256 `POST /chunks/verify`.  
   *Always available:* Downloads use AP single-replica retrieval (`ResilientChunkFetcher` fallback) and `CachingMetadataProxy` serves hot lookups even under DB load, while `SUSPECT` debounce prevents unnecessary churn during brief Tailscale drops.
7. **A brand-new feature is added mid-conversation (e.g., expiring signed public download links or audit log export) — where does it slot in?**  
   Follow the layers: (1) Schema & SQL in `db/sqlite.go` + `repository/repository.go` (plus cache invalidation in `caching_proxy.go` if it mutates cached data); (2) Domain logic in `service/coordinator_service.go` (injecting any new collaborator via `service.New`); (3) Wire DTOs in `internal/protocol/`; (4) HTTP route + RBAC middleware in `handler/handler.go`; (5) UI control in `internal/client/web/`. Never bypass `Service` from `Handler` and never send plaintext keys to the Coordinator.

---

## 8. Honest Limitations & Future Improvements

Naming real limitations shows engineering maturity:
1. **Single-Node Coordinator & SQLite Write Serialization:** `SetMaxOpenConns(1)` and in-memory `CachingMetadataProxy` / `TokenBucket` / `EventBus` limit horizontal scaling of the Coordinator. *With 2 more weeks:* implement a `PostgresMetadataRepository` behind `MetadataRepository`, move cache + rate limiting to Redis, and use Postgres advisory locks for single-leader `RunMonitor`/`RunGC`.
2. **Retry + Fallback Without a Stateful Circuit Breaker:** `ResilientChunkFetcher` handles per-request timeouts, exponential backoff, and replica fallback, but doesn't keep a cross-request `Closed -> Open -> Half-Open` circuit breaker per Storage Node URL. *With 2 more weeks:* add a per-node circuit breaker map inside `ResilientChunkFetcher` so a persistently dead node is skipped immediately for 30s without burning `2s` timeouts on every chunk.
3. **Plain HTTP on Demo VM (`nip.io`):** The Azure demo runs over HTTP (`:8080` / `:8090`), requiring the `<textarea>` + `document.execCommand('copy')` clipboard fallback and `Secure=false` cookies on HTTP. *With 2 more weeks:* put Caddy/Nginx with Let's Encrypt TLS in front of `:8080` and `:8090` (enabling `Secure` cookies, HTTP/2, and native Clipboard API).
4. **In-Memory `LogStore` (500 Entries):** Logs reset on Coordinator restart and aren't exported to OpenTelemetry/Prometheus. *With 2 more weeks:* expose `/metrics` (Prometheus) and forward structured JSON logs to Loki/CloudWatch.
5. **Local Vault Sync Across Devices:** `~/.nexus/vault.json` keeps plaintext filenames strictly off the Coordinator, meaning logging in on a second device requires importing the share tokens. *With 2 more weeks:* store a client-encrypted vault blob (encrypted with a password-derived Argon2id master key) on the Coordinator so multi-device sync works while remaining 100% zero-knowledge.
