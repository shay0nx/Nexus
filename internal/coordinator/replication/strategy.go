// Package replication provides swappable replication policies and event-driven repair orchestration.
//
// [SADP: Strategy Pattern & OCP]
// ReplicationStrategy decouples target replica calculation from CoordinatorService so new
// policies (e.g., FixedReplicationStrategy, AdaptivePopularityStrategy) can be swapped or
// added via NewStrategy without modifying service logic.
package replication

import (
	"fmt"
	"sort"
	"strings"
)

// [SADP: Strategy Pattern & OCP]
// ReplicationStrategy computes the desired replica count for a file.
// Note: currentHealthy is provided for future load/health-aware strategies and is unused by
// FixedReplicationStrategy and AdaptivePopularityStrategy.
type ReplicationStrategy interface {
	Name() string
	TargetReplicas(accessCount int, currentHealthy int, minReplicas int, maxReplicas int) int
}

// [SADP: Strategy Pattern & OCP]
// FixedReplicationStrategy always targets minReplicas (clamped to >= 1) regardless of popularity.
type FixedReplicationStrategy struct{}

func (FixedReplicationStrategy) Name() string { return "fixed" }

func (FixedReplicationStrategy) TargetReplicas(_ int, _ int, minReplicas int, _ int) int {
	if minReplicas < 1 {
		return 1
	}
	return minReplicas
}

// [SADP: Strategy Pattern & OCP]
// AdaptivePopularityStrategy scales the target replica count between minReplicas and maxReplicas
// as a file's accessCount crosses configured popularity thresholds.
type AdaptivePopularityStrategy struct {
	Thresholds []int
}

// NewAdaptivePopularityStrategy constructs an AdaptivePopularityStrategy with sorted thresholds.
// Defaults to {5, 15, 30} if no thresholds are provided.
func NewAdaptivePopularityStrategy(thresholds ...int) *AdaptivePopularityStrategy {
	src := thresholds
	if len(src) == 0 {
		src = []int{5, 15, 30}
	}
	cp := make([]int, len(src))
	copy(cp, src)
	sort.Ints(cp)
	return &AdaptivePopularityStrategy{Thresholds: cp}
}

func (*AdaptivePopularityStrategy) Name() string { return "adaptive" }

func (s *AdaptivePopularityStrategy) TargetReplicas(accessCount int, _ int, minReplicas int, maxReplicas int) int {
	lo := minReplicas
	if lo < 1 {
		lo = 1
	}
	hi := maxReplicas
	if hi < lo {
		hi = lo
	}

	boost := 0
	for _, threshold := range s.Thresholds {
		if accessCount >= threshold {
			boost++
		}
	}

	target := lo + boost
	if target > hi {
		target = hi
	}
	return target
}

// NewStrategy instantiates a ReplicationStrategy by name ("fixed" or "adaptive").
func NewStrategy(name string, hotThresholds []int) (ReplicationStrategy, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "fixed":
		return FixedReplicationStrategy{}, nil
	case "adaptive":
		return NewAdaptivePopularityStrategy(hotThresholds...), nil
	default:
		return nil, fmt.Errorf("replication: unknown strategy %q (expected adaptive or fixed)", name)
	}
}

var (
	_ ReplicationStrategy = FixedReplicationStrategy{}
	_ ReplicationStrategy = (*AdaptivePopularityStrategy)(nil)
)
