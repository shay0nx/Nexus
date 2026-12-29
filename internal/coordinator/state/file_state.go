// Package state implements the file replica health lifecycle using the State Pattern.
//
// [SADP: State Pattern]
// [SADP: SRP - Single Responsibility Principle]
// Encapsulates allowed transitions between HEALTHY, UNDER_REPLICATED, and REPAIRING
// so invalid lifecycle jumps (e.g., HEALTHY -> REPAIRING or UNDER_REPLICATED -> HEALTHY
// without repairing) are rejected with ErrInvalidTransition.
package state

import (
	"errors"
	"fmt"
)

// Name is the persisted string identifier for a FileState.
type Name string

const (
	Healthy         Name = "HEALTHY"
	UnderReplicated Name = "UNDER_REPLICATED"
	Repairing       Name = "REPAIRING"
)

// ErrInvalidTransition is returned when a state transition is disallowed by the lifecycle.
var ErrInvalidTransition = errors.New("state: invalid transition")

// [SADP: State Pattern]
// FileState defines the permitted lifecycle actions for a file's replication health.
type FileState interface {
	Name() Name
	MarkUnderReplicated() (FileState, error)
	StartRepair() (FileState, error)
	CompleteRepair() (FileState, error)
}

// FromName reconstructs the concrete FileState for a persisted state name.
func FromName(n string) (FileState, error) {
	switch Name(n) {
	case Healthy:
		return HealthyState{}, nil
	case UnderReplicated:
		return UnderReplicatedState{}, nil
	case Repairing:
		return RepairingState{}, nil
	default:
		return nil, fmt.Errorf("%w: unknown state %q", ErrInvalidTransition, n)
	}
}

// [SADP: State Pattern]
// HealthyState represents a file whose chunks all meet or exceed TargetReplicas.
type HealthyState struct{}

func (HealthyState) Name() Name { return Healthy }

func (HealthyState) MarkUnderReplicated() (FileState, error) {
	return UnderReplicatedState{}, nil
}

func (HealthyState) StartRepair() (FileState, error) {
	return nil, fmt.Errorf("%w: %s -> StartRepair", ErrInvalidTransition, Healthy)
}

func (HealthyState) CompleteRepair() (FileState, error) {
	return nil, fmt.Errorf("%w: %s -> CompleteRepair", ErrInvalidTransition, Healthy)
}

// [SADP: State Pattern]
// UnderReplicatedState represents a file missing one or more required replicas.
type UnderReplicatedState struct{}

func (UnderReplicatedState) Name() Name { return UnderReplicated }

func (UnderReplicatedState) MarkUnderReplicated() (FileState, error) {
	// Idempotent: additional node failures keep the file UNDER_REPLICATED.
	return UnderReplicatedState{}, nil
}

func (UnderReplicatedState) StartRepair() (FileState, error) {
	return RepairingState{}, nil
}

func (UnderReplicatedState) CompleteRepair() (FileState, error) {
	return nil, fmt.Errorf("%w: %s -> CompleteRepair (must repair first)", ErrInvalidTransition, UnderReplicated)
}

// [SADP: State Pattern]
// RepairingState represents a file actively undergoing chunk re-replication.
type RepairingState struct{}

func (RepairingState) Name() Name { return Repairing }

func (RepairingState) MarkUnderReplicated() (FileState, error) {
	// Allowed when repair is incomplete, fails, or another node goes down mid-repair.
	return UnderReplicatedState{}, nil
}

func (RepairingState) StartRepair() (FileState, error) {
	return nil, fmt.Errorf("%w: %s -> StartRepair (already repairing)", ErrInvalidTransition, Repairing)
}

func (RepairingState) CompleteRepair() (FileState, error) {
	return HealthyState{}, nil
}

var (
	_ FileState = HealthyState{}
	_ FileState = UnderReplicatedState{}
	_ FileState = RepairingState{}
)
