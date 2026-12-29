package state

import (
	"errors"
	"testing"
)

func TestFileStateTransitions(t *testing.T) {
	cases := []struct {
		name      string
		start     FileState
		action    string
		fn        func(FileState) (FileState, error)
		wantNext  Name
		wantError bool
	}{
		// HealthyState
		{name: "Healthy->MarkUnderReplicated", start: HealthyState{}, action: "MarkUnderReplicated", fn: FileState.MarkUnderReplicated, wantNext: UnderReplicated},
		{name: "Healthy->StartRepair", start: HealthyState{}, action: "StartRepair", fn: FileState.StartRepair, wantError: true},
		{name: "Healthy->CompleteRepair", start: HealthyState{}, action: "CompleteRepair", fn: FileState.CompleteRepair, wantError: true},

		// UnderReplicatedState
		{name: "UnderReplicated->MarkUnderReplicated", start: UnderReplicatedState{}, action: "MarkUnderReplicated", fn: FileState.MarkUnderReplicated, wantNext: UnderReplicated},
		{name: "UnderReplicated->StartRepair", start: UnderReplicatedState{}, action: "StartRepair", fn: FileState.StartRepair, wantNext: Repairing},
		{name: "UnderReplicated->CompleteRepair", start: UnderReplicatedState{}, action: "CompleteRepair", fn: FileState.CompleteRepair, wantError: true},

		// RepairingState
		{name: "Repairing->MarkUnderReplicated", start: RepairingState{}, action: "MarkUnderReplicated", fn: FileState.MarkUnderReplicated, wantNext: UnderReplicated},
		{name: "Repairing->StartRepair", start: RepairingState{}, action: "StartRepair", fn: FileState.StartRepair, wantError: true},
		{name: "Repairing->CompleteRepair", start: RepairingState{}, action: "CompleteRepair", fn: FileState.CompleteRepair, wantNext: Healthy},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next, err := tc.fn(tc.start)
			if tc.wantError {
				if !errors.Is(err, ErrInvalidTransition) {
					t.Fatalf("expected ErrInvalidTransition, got %v (next=%v)", err, next)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if next.Name() != tc.wantNext {
				t.Fatalf("got state %q, want %q", next.Name(), tc.wantNext)
			}
		})
	}
}

func TestFromName(t *testing.T) {
	for _, n := range []Name{Healthy, UnderReplicated, Repairing} {
		st, err := FromName(string(n))
		if err != nil {
			t.Fatalf("FromName(%q) error: %v", n, err)
		}
		if st.Name() != n {
			t.Fatalf("FromName(%q) returned %q", n, st.Name())
		}
	}

	if _, err := FromName("CORRUPTED"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for unknown state, got %v", err)
	}
}
