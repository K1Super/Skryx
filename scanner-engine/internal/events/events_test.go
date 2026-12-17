package events

import (
	"testing"
	"time"
)

func TestHubPublishAndReplay(t *testing.T) {
	hub := NewHub()
	first := hub.Publish(Event{Table: "scan_tasks", Op: "INSERT", ResourceID: "t1"})
	second := hub.Publish(Event{Table: "scan_results", Op: "INSERT", ResourceID: "f1"})
	if first.ID != 1 || second.ID != 2 {
		t.Fatalf("ids = %d, %d", first.ID, second.ID)
	}

	channel, cancel := hub.Subscribe(1)
	defer cancel()
	select {
	case event := <-channel:
		if event.ID != 2 || event.Table != "scan_results" {
			t.Fatalf("backlog event = %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("expected backlog event")
	}

	hub.Publish(Event{Table: "approvals", Op: "UPDATE", ResourceID: "a1"})
	select {
	case event := <-channel:
		if event.ID != 3 || event.Table != "approvals" {
			t.Fatalf("live event = %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("expected live event")
	}

	cancel()
	cancel()
}

func TestHubBufferIsBounded(t *testing.T) {
	hub := NewHub()
	for index := 0; index < maxBuffer+10; index++ {
		hub.Publish(Event{Table: "scan_tasks", ResourceID: "row"})
	}
	channel, cancel := hub.Subscribe(0)
	defer cancel()
	count := 0
	for {
		select {
		case <-channel:
			count++
			if count == maxBuffer {
				return
			}
		case <-time.After(time.Second):
			t.Fatalf("buffered events = %d, want %d", count, maxBuffer)
		}
	}
}

func TestParseNotification(t *testing.T) {
	event, ok := ParseNotification("skryx_scan_results", "")
	if !ok {
		t.Fatal("expected parsable channel")
	}
	if event.Table != "scan_results" || event.Type != "change" {
		t.Fatalf("event = %#v", event)
	}
	if _, ok := ParseNotification("unrelated_channel", ""); ok {
		t.Fatal("foreign channel must be rejected")
	}
	if _, ok := ParseNotification(ChannelPrefix, ""); ok {
		t.Fatal("empty table must be rejected")
	}
}
