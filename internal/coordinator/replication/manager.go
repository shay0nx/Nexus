package replication

import (
	"context"

	"nexus/internal/coordinator/events"
	"nexus/internal/observability"
)

const defaultQueueSize = 256

// [SADP: DIP]
// Healer abstracts the repair and return-rebalancing operations invoked by Manager when
// NodeDown, NodeRecovered, or FileHot events arrive.
// Defining this interface here avoids an import cycle (service imports replication, never the reverse).
type Healer interface {
	HandleNodeDown(ctx context.Context, nodeID string) error
	HandleNodeRecovered(ctx context.Context, nodeID string) error
	HandleFileHot(ctx context.Context, fileIDHash string) error
}

// [SADP: Observer Pattern]
// [SADP: SRP - Single Responsibility Principle]
// Manager subscribes to NodeDown, NodeRecovered, and FileHot events on the EventBus and dispatches them
// asynchronously to a single worker goroutine so Publish never blocks on network I/O.
type Manager struct {
	sub    events.Subscriber
	healer Healer
	logger *observability.Logger
	jobs   chan events.Event
}

// NewManager creates a replication Manager with a bounded event queue.
func NewManager(sub events.Subscriber, healer Healer, logger *observability.Logger, queueSize int) *Manager {
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	return &Manager{
		sub:    sub,
		healer: healer,
		logger: logger,
		jobs:   make(chan events.Event, queueSize),
	}
}

// Start subscribes to TopicNodeDown, TopicNodeRecovered, and TopicFileHot and starts the background worker goroutine.
// Unsubscribes and exits cleanly when ctx is canceled.
func (m *Manager) Start(ctx context.Context) {
	enqueue := func(evCtx context.Context, e events.Event) {
		select {
		case m.jobs <- e:
		default:
			if m.logger != nil {
				m.logger.Warn(evCtx, "replication job queue full; dropping event (reconcile loop will recover)", "topic", string(e.Topic()))
			}
		}
	}

	unsubDown := m.sub.Subscribe(events.TopicNodeDown, enqueue)
	unsubRecovered := m.sub.Subscribe(events.TopicNodeRecovered, enqueue)
	unsubHot := m.sub.Subscribe(events.TopicFileHot, enqueue)

	go func() {
		defer unsubDown()
		defer unsubRecovered()
		defer unsubHot()

		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-m.jobs:
				m.process(ctx, ev)
			}
		}
	}()
}

func (m *Manager) process(parentCtx context.Context, ev events.Event) {
	switch e := ev.(type) {
	case events.NodeDownEvent:
		traceID := e.TraceID
		if traceID == "" {
			traceID = observability.NewTraceID()
		}
		jobCtx := observability.ContextWithTraceID(parentCtx, traceID)
		if err := m.healer.HandleNodeDown(jobCtx, e.NodeID); err != nil && m.logger != nil {
			m.logger.Warn(jobCtx, "handle NodeDownEvent failed", "nodeId", e.NodeID, "error", err.Error())
		}

	case events.NodeRecoveredEvent:
		traceID := e.TraceID
		if traceID == "" {
			traceID = observability.NewTraceID()
		}
		jobCtx := observability.ContextWithTraceID(parentCtx, traceID)
		if err := m.healer.HandleNodeRecovered(jobCtx, e.NodeID); err != nil && m.logger != nil {
			m.logger.Warn(jobCtx, "handle NodeRecoveredEvent failed", "nodeId", e.NodeID, "error", err.Error())
		}

	case events.FileHotEvent:
		traceID := e.TraceID
		if traceID == "" {
			traceID = observability.NewTraceID()
		}
		jobCtx := observability.ContextWithTraceID(parentCtx, traceID)
		jobCtx = observability.ContextWithFileID(jobCtx, e.FileIDHash)
		if err := m.healer.HandleFileHot(jobCtx, e.FileIDHash); err != nil && m.logger != nil {
			m.logger.Warn(jobCtx, "handle FileHotEvent failed", "fileId", e.FileIDHash, "error", err.Error())
		}
	}
}
