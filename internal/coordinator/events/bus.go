// Package events provides an in-process publish/subscribe EventBus for Coordinator domain events.
//
// [SADP: Observer Pattern]
// [SADP: SRP - Single Responsibility Principle]
// EventBus decouples event producers (heartbeat monitor, hot-file lookup path) from subscribers
// (ReplicationManager) via TopicNodeDown and TopicFileHot events.
package events

import (
	"context"
	"sync"
	"time"
)

// Topic identifies a category of Coordinator domain events.
type Topic string

const (
	TopicNodeDown      Topic = "NodeDown"
	TopicNodeRecovered Topic = "NodeRecovered"
	TopicFileHot       Topic = "FileHot"
)

// Event is implemented by all messages dispatched over EventBus.
type Event interface {
	Topic() Topic
}

// NodeDownEvent is published when a Storage Node misses heartbeats beyond the configured timeout.
type NodeDownEvent struct {
	NodeID        string
	Address       string
	LastHeartbeat time.Time
	TraceID       string
}

func (NodeDownEvent) Topic() Topic { return TopicNodeDown }

// NodeRecoveredEvent is published when a previously DOWN Storage Node returns ONLINE,
// triggering SHA-256 return integrity verification and excess replica rebalancing.
type NodeRecoveredEvent struct {
	NodeID  string
	Address string
	TraceID string
}

func (NodeRecoveredEvent) Topic() Topic { return TopicNodeRecovered }

// FileHotEvent is published when a file's access count triggers a higher replication target.
type FileHotEvent struct {
	FileIDHash  string
	AccessCount int
	OldTarget   int
	NewTarget   int
	TraceID     string
}

func (FileHotEvent) Topic() Topic { return TopicFileHot }

// Handler receives published events for a subscribed Topic.
// Subscribers performing slow I/O should enqueue work asynchronously rather than blocking Publish.
type Handler func(ctx context.Context, e Event)

// Publisher publishes domain events to registered observers.
type Publisher interface {
	Publish(ctx context.Context, e Event)
}

// Subscriber registers handlers for domain event topics.
type Subscriber interface {
	Subscribe(t Topic, h Handler) (unsubscribe func())
}

// [SADP: Observer Pattern]
// EventBus is a thread-safe in-process pub/sub bus with panic isolation per handler.
type EventBus struct {
	mu     sync.RWMutex
	subs   map[Topic]map[int]Handler
	nextID int
}

var (
	_ Publisher  = (*EventBus)(nil)
	_ Subscriber = (*EventBus)(nil)
)

// NewEventBus creates an empty EventBus.
func NewEventBus() *EventBus {
	return &EventBus{
		subs: make(map[Topic]map[int]Handler),
	}
}

// Subscribe registers h for topic t and returns an idempotent unsubscribe function.
func (b *EventBus) Subscribe(t Topic, h Handler) func() {
	if h == nil {
		return func() {}
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.subs[t] == nil {
		b.subs[t] = make(map[int]Handler)
	}
	id := b.nextID
	b.nextID++
	b.subs[t][id] = h

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if topicSubs, ok := b.subs[t]; ok {
			delete(topicSubs, id)
		}
	}
}

// Publish synchronously delivers e to all subscribers registered for e.Topic().
// Handlers are snapshotted under the read lock and invoked with panic recovery so one
// misbehaving subscriber cannot disrupt others.
func (b *EventBus) Publish(ctx context.Context, e Event) {
	if e == nil {
		return
	}

	b.mu.RLock()
	topicSubs := b.subs[e.Topic()]
	snapshot := make([]Handler, 0, len(topicSubs))
	for _, h := range topicSubs {
		snapshot = append(snapshot, h)
	}
	b.mu.RUnlock()

	for _, h := range snapshot {
		invokeSafely(ctx, h, e)
	}
}

func invokeSafely(ctx context.Context, h Handler, e Event) {
	defer func() {
		_ = recover()
	}()
	h(ctx, e)
}
