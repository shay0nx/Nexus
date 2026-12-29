package replication

import "testing"

func TestFixedReplicationStrategy(t *testing.T) {
	s := FixedReplicationStrategy{}
	if s.Name() != "fixed" {
		t.Fatalf("expected name fixed, got %q", s.Name())
	}
	for _, access := range []int{0, 5, 50, 1000} {
		if got := s.TargetReplicas(access, 2, 2, 5); got != 2 {
			t.Fatalf("access=%d: expected 2, got %d", access, got)
		}
	}
	if got := s.TargetReplicas(10, 0, 0, 3); got != 1 {
		t.Fatalf("expected min clamp to 1, got %d", got)
	}
}

func TestAdaptivePopularityStrategy(t *testing.T) {
	s := NewAdaptivePopularityStrategy(5, 15, 30)
	if s.Name() != "adaptive" {
		t.Fatalf("expected name adaptive, got %q", s.Name())
	}

	cases := []struct {
		access int
		want   int
	}{
		{access: 0, want: 2},
		{access: 4, want: 2},
		{access: 5, want: 3},
		{access: 15, want: 4},
		{access: 100, want: 4}, // clamped to maxReplicas=4
	}
	for _, tc := range cases {
		if got := s.TargetReplicas(tc.access, 2, 2, 4); got != tc.want {
			t.Errorf("access=%d: got %d, want %d", tc.access, got, tc.want)
		}
	}
}

func TestNewStrategy(t *testing.T) {
	s, err := NewStrategy("fixed", nil)
	if err != nil || s.Name() != "fixed" {
		t.Fatalf("NewStrategy(fixed) = (%v, %v)", s, err)
	}
	s, err = NewStrategy("adaptive", []int{2, 4})
	if err != nil || s.Name() != "adaptive" {
		t.Fatalf("NewStrategy(adaptive) = (%v, %v)", s, err)
	}
	if _, err := NewStrategy("random", nil); err == nil {
		t.Fatalf("expected error for unknown strategy")
	}
}
