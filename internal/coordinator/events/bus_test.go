package events

import (
	"context"
	"testing"
)

func TestEventBus(t *testing.T) {
	ctx := context.Background()

	t.Run("delivers events by topic and supports unsubscribe", func(t *testing.T) {
		bus := NewEventBus()
		var downCount, hotCount int

		unsubDown := bus.Subscribe(TopicNodeDown, func(_ context.Context, e Event) {
			if _, ok := e.(NodeDownEvent); ok {
				downCount++
			}
		})
		bus.Subscribe(TopicFileHot, func(_ context.Context, e Event) {
			if _, ok := e.(FileHotEvent); ok {
				hotCount++
			}
		})

		bus.Publish(ctx, NodeDownEvent{NodeID: "n1"})
		if downCount != 1 || hotCount != 0 {
			t.Fatalf("after NodeDown: down=%d hot=%d", downCount, hotCount)
		}

		bus.Publish(ctx, FileHotEvent{FileIDHash: "abc"})
		if downCount != 1 || hotCount != 1 {
			t.Fatalf("after FileHot: down=%d hot=%d", downCount, hotCount)
		}

		unsubDown()
		bus.Publish(ctx, NodeDownEvent{NodeID: "n2"})
		if downCount != 1 {
			t.Fatalf("expected no delivery after unsubscribe, got down=%d", downCount)
		}
	})

	t.Run("panicking subscriber does not block other subscribers", func(t *testing.T) {
		bus := NewEventBus()
		called := 0

		bus.Subscribe(TopicNodeDown, func(_ context.Context, _ Event) {
			panic("boom")
		})
		bus.Subscribe(TopicNodeDown, func(_ context.Context, _ Event) {
			called++
		})

		bus.Publish(ctx, NodeDownEvent{NodeID: "n1"})
		if called != 1 {
			t.Fatalf("expected healthy subscriber to be called once, got %d", called)
		}
	})
}
