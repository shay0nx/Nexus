# ADR-003: AP-Oriented Chunk Retrieval Paired with End-to-End STREAM & Manifest Cryptographic Integrity

## Status

Accepted

## Context

In a distributed storage cluster, Storage Nodes can crash abruptly, experience transient network timeouts, or suffer disk corruption / malicious byte tampering. Under the CAP theorem, when a network partition or node failure isolates one or more replicas, the retrieval path must decide between blocking until a quorum agrees (CP) or serving from any reachable replica (AP).

Simultaneously, NEXUS treats Storage Nodes as untrusted Data Plane workers. Prioritizing availability must never allow a client to accept a bit-flipped, substituted, reordered, duplicated, or truncated file.

## Decision

Design the retrieval path to favor **AP (Availability + Partition Tolerance)** while enforcing **end-to-end cryptographic integrity** on the Client:

1. **AP Retrieval with Client Resilience (`internal/client/resilience/http_client.go`):**
   - Any single live replica can serve `GET /chunks/{hash}` without cross-node quorum coordination.
   - `ResilientChunkFetcher` applies a per-attempt context **Timeout**, **Exponential Backoff Retries** against transient failures, and automatic **Fallback** to the next live replica URL.
   - Background self-healing (`NodeDownEvent` -> `ReplicationManager` -> `POST /replicate`) restores replica counts eventually without blocking active downloads.
2. **Three-Layer Cryptographic Integrity Verification (`internal/crypto/` & `internal/client/facade/`):**
   - **Signed Manifest (`Ed25519`):** `DownloadFacade` verifies the Ed25519 signature over the canonical `Manifest` bytes (`fileIdHash`, ordered chunk SHA-256 hashes, ciphertext lengths, version, and encrypted metadata) before trusting any chunk list.
   - **Content-Addressed Hash Check (`SHA-256`):** `ResilientChunkFetcher` verifies `SHA-256(body) == manifest.Chunks[i].Hash` on every fetched chunk. A bit-flipped replica is immediately treated as a failed attempt, triggering automatic fallback to an intact replica — or hard failure if all replicas are corrupted.
   - **Authenticated Encryption with STREAM Nonces (`XChaCha20-Poly1305`):** Each chunk is decrypted with a deterministic 24-byte nonce (`base15 || uint64_be(seq) || final_flag`, where `0x01` marks the final chunk and `0x00` marks non-final chunks) and authenticated Poly1305 tag, rejecting chunk reordering, duplication, truncation, or ciphertext modification.

## Alternatives Considered

1. **CP Synchronous Quorum Reads/Writes:** Requiring a majority quorum (e.g., 2 of 3 replicas) to agree on every `GET` increases tail latency and makes files unavailable during multi-node outages, even though chunks are immutable and content-addressed.
2. **Trusting Storage Node HTTP 200 Responses Without STREAM Nonces:** Relying only on TLS or HTTP status codes leaves the client vulnerable to silent disk bit-rot or a compromised Storage Node serving truncated/swapped chunks.

## Consequences

### Positive
- **High Read Availability:** A file remains downloadable as long as at least one untampered replica of each chunk is reachable.
- **Self-Defending Fallback:** Silent corruption on one Storage Node does not break downloads — `ResilientChunkFetcher` detects the SHA-256 mismatch and automatically fetches the chunk from a healthy peer.
- **Zero Corrupted Output:** If every replica of a chunk is tampered with (or the manifest is forged), `DownloadFacade` fails deterministically and never writes unverified plaintext to disk.

### Negative / Trade-offs
- **Immutability Assumption:** Because content-addressed chunks are never mutated in place, updating a file requires uploading a new version/manifest rather than patching bytes on disk.
- **Eventual Replica Convergence:** After a node failure or popularity spike, replica counts converge asynchronously via the Coordinator's `EventBus` and `ReplicationManager` rather than blocking client requests.
