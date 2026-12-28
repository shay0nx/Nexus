// Package replication provides adaptive and fixed replication policies and repair orchestration.
//
// [SADP: Strategy] (planned) ReplicationStrategy defines a swappable algorithm for determining target replica counts
// (e.g., FixedReplicationStrategy vs. AdaptivePopularityStrategy).
// [SADP: OCP - Open/Closed Principle] (planned) New replication policies can be added without modifying ReplicationManager.
package replication

// ReplicationStrategy computes desired replication factors and placement decisions.
type ReplicationStrategy interface{}
