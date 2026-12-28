// Package events provides an in-process publish/subscribe EventBus for Coordinator domain events.
//
// [SADP: Observer] (planned) EventBus decouples event producers (health checker, access tracker)
// from subscribers such as ReplicationManager, emitting NodeDown and FileHot events.
package events

// EventType identifies domain events emitted on the EventBus.
type EventType string

const (
	// EventNodeDown is emitted when a Storage Node misses heartbeats and is marked unavailable.
	EventNodeDown EventType = "NodeDown"
	// EventFileHot is emitted when a file's access rate crosses the popularity threshold.
	EventFileHot EventType = "FileHot"
)

// EventBus is a placeholder for the Coordinator's pub/sub event dispatcher.
type EventBus struct{}
