// Package state models the file replica health lifecycle.
//
// [SADP: State] (planned) Enforces valid transitions along:
// HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY
// and rejects invalid state transitions.
package state

// ReplicaHealth represents a state in the file replica health lifecycle.
type ReplicaHealth string

const (
	HealthHealthy         ReplicaHealth = "HEALTHY"
	HealthUnderReplicated ReplicaHealth = "UNDER_REPLICATED"
	HealthRepairing       ReplicaHealth = "REPAIRING"
)
