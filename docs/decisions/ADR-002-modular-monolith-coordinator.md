# ADR-002: Modular Monolith with Strict Layered Architecture for the Coordinator

## Status

Accepted

## Context

The NEXUS Coordinator performs several distinct Control Plane responsibilities: HTTP request handling and rate limiting, read-only dashboard rendering, node registration and heartbeat tracking, upload placement allocation, manifest verification, popularity-driven replication policy, health state machine enforcement, event dispatch, and SQLite persistence.

We need an internal structure that keeps these responsibilities cleanly isolated (SRP), allows swapping policies and storage backends without rewriting business logic (OCP & DIP), guarantees ACID consistency across `nodes`, `files`, and `chunk_locations`, and remains straightforward to build, test, and demonstrate as a single Go binary.

## Decision

Implement the Coordinator as a **Modular Monolith** following **Strict Layered Architecture**, where dependencies flow strictly downward:

```
Presentation / Controller Layer
  internal/coordinator/middleware (Logging -> RateLimit decorators)
  internal/coordinator/handler    (REST JSON handlers + embedded /dashboard MVC view)
        │  depends on CoordinatorAPI interface (DIP)
        ▼
Application / Domain Service Layer
  internal/coordinator/service     (CoordinatorService, HTTPNodeClient)
  internal/coordinator/replication (ReplicationStrategy, ReplicationManager)
  internal/coordinator/state       (HealthyState, UnderReplicatedState, RepairingState)
  internal/coordinator/events      (in-process EventBus Observer)
        │  depends on MetadataRepository / NodeRepository / FileRepository (ISP & DIP)
        ▼
Data Access Layer
  internal/coordinator/repository  (CachingMetadataProxy -> SQLiteMetadataRepository)
        │
        ▼
Persistence Layer
  internal/coordinator/db          (SQLite Singleton via modernc.org/sqlite)
  internal/coordinator/config      (AppConfig Singleton)
```

Key architectural rules enforced in code:
- `handler` depends only on the `CoordinatorAPI` interface and never imports `repository` or `db`.
- `service` receives `MetadataRepository`, `ReplicationStrategy`, `EventBus`, and `NodeClient` via constructor injection (`service.New`).
- `dashboard.go` is a strictly read-only MVC Presentation View consuming the existing `/status` JSON endpoint with zero business logic in the HTML template.

## Alternatives Considered

1. **Microservices per Control Plane Domain (Node Service, Metadata Service, Replication Service):** Adds inter-service RPC latency, distributed transaction hazards between `nodes` and `chunk_locations`, container orchestration overhead, and failure modes that provide no benefit at this scale.
2. **Flat Single-Package HTTP Server:** Putting SQL queries, state transitions, and replication math directly inside HTTP handlers violates SRP and DIP, making unit tests slow and tightly coupled to HTTP and SQLite.

## Consequences

### Positive
- **ACID Transactional Integrity:** File commits (`files` + `chunk_locations`) and replica updates execute atomically inside a single SQLite database without distributed two-phase commit.
- **High Testability:** Each layer and pattern (`state`, `replication`, `events`, `repository`, `service`, `handler`) is unit-tested independently using injected interfaces and `:memory:` SQLite.
- **Evolutionary Extraction Seam:** Because module boundaries are defined by narrow interfaces (`MetadataRepository`, `ReplicationStrategy`, `NodeClient`, `Healer`), the SQLite repository can be swapped for PostgreSQL or `ReplicationManager` extracted into an external worker without modifying `CoordinatorService`.

### Negative / Trade-offs
- **Shared Process & Write Lock:** All Control Plane modules scale together inside one OS process, and SQLite serializes concurrent writes (`MaxOpenConns(1)`).
- **Mitigations:** Hot read traffic (`GetFileLocations`) is offloaded by `CachingMetadataProxy` (TTL cache-aside), and heavy byte transfers never touch the Coordinator.
