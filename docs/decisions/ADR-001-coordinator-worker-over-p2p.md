# ADR-001: Coordinator-Worker Control/Data Plane Separation over Peer-to-Peer DHT

## Status

Accepted

## Context

NEXUS is a zero-knowledge, post-quantum distributed file storage system built for CSC 4273 (Software Architecture & Design Patterns). It must satisfy four competing architectural requirements simultaneously:

1. **Zero-Knowledge Privacy:** No server component may ever see plaintext file contents, original filenames, or encryption keys.
2. **Global Popularity-Aware Replication:** `AdaptivePopularityStrategy` must observe file access counts and dynamically scale replica targets between `minReplicas` and `maxReplicas`, choosing target Storage Nodes ordered by live health and available disk capacity.
3. **Deterministic Failure Detection & Self-Healing:** Node crashes must be detected reliably via heartbeats, file health states must transition cleanly (`HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY`), and missing chunks must be restored onto healthy nodes.
4. **High Data-Plane Throughput:** Multi-chunk file uploads and downloads must not bottleneck on a central server.

## Decision

Adopt a **Coordinator-Worker architecture** with strict **Control Plane / Data Plane separation**:

- **Control Plane (`cmd/coordinator`, `internal/coordinator/`):** A single logical Coordinator maintains cluster membership (`nodes`), blinded file metadata (`H(ID) = SHA-256(rawID)` and Ed25519-signed `manifest_json`), `access_count`, `health_state`, and `chunk_locations` in SQLite. It allocates upload targets, serves live chunk replica URLs, runs the heartbeat monitor, and issues repair commands.
- **Data Plane (`cmd/storagenode`, `internal/storagenode/`):** Independent, stateless HTTP Storage Nodes store opaque, content-addressed encrypted blobs (`<dir>/<sha256hash>`) on local disk. Clients upload (`PUT /chunks/{hash}`) and download (`GET /chunks/{hash}`) encrypted chunks **directly** to and from Storage Nodes, completely bypassing the Coordinator. Self-healing transfers chunks peer-to-peer between Storage Nodes when the Coordinator invokes `POST /replicate`.

## Alternatives Considered

1. **Pure Peer-to-Peer / Kademlia DHT:** Eliminates a central coordinator, but introduces routing churn, gossip convergence delays, and makes global popularity tracking (`AdaptivePopularityStrategy`), capacity-sorted placement, and deterministic `State`-pattern health transitions significantly harder to reason about and verify within course scope.
2. **Proxy-All Gateway Coordinator:** Clients stream file bytes through the Coordinator, which forwards chunks to Storage Nodes. This simplifies client code slightly but turns the Coordinator into a bandwidth and memory bottleneck and weakens Control/Data Plane isolation.

## Consequences

### Positive
- **Clean Control Plane Logic:** Having a single authoritative metadata view makes `Strategy` (adaptive vs. fixed replication), `State` (replica health lifecycle), and `Observer` (`NodeDownEvent` / `FileHotEvent` -> `ReplicationManager`) deterministic and easy to test.
- **Scalable Data Plane:** Coordinator network and CPU overhead is $O(\text{metadata})$, independent of chunk payload size (including 1 MiB / 5 MiB PURBS padded chunks).
- **Zero-Knowledge Preserved:** Even though metadata is centralized, the Coordinator only observes blinded `H(ID)` hashes, opaque chunk hashes, and signed manifests whose filename metadata is encrypted client-side.

### Negative / Trade-offs
- **Control Plane Single Point of Failure (SPOF):** If the Coordinator process stops, new uploads and metadata lookups pause until it restarts.
- **Mitigations:** Storage Nodes are stateless and automatically re-register on restart (`internal/storagenode/registrar`), Coordinator state is persisted durably in SQLite (WAL mode), and `CachingMetadataProxy` reduces SQLite read pressure on hot lookups. In production, the Coordinator could be evolved to Raft-replicated metadata nodes behind the existing `MetadataRepository` interface.
