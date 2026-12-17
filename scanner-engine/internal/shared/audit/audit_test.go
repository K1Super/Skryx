package audit

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCanonicalPayloadIsStable(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 11, 12, 123456789, time.FixedZone("CST", 8*3600))
	event := Event{
		Actor:        "admin",
		Action:       "test",
		ResourceType: "unit",
		Detail:       json.RawMessage(`{"b":2,"a":1}`),
		OccurredAt:   at,
	}
	first, err := canonicalPayload(event)
	if err != nil {
		t.Fatal(err)
	}
	second, err := canonicalPayload(event)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("canonical payload is not stable")
	}
	var decoded Event
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.OccurredAt.Equal(at.UTC().Truncate(time.Microsecond)) {
		t.Fatalf("occurred_at not normalized: %v", decoded.OccurredAt)
	}
}

func TestChainHashChangesWithPrevOrPayload(t *testing.T) {
	prev := make([]byte, 32)
	payload := []byte(`{"action":"a"}`)
	base := chainHash(prev, payload)
	if bytesEqual(base, chainHash([]byte{1}, payload)) {
		t.Fatal("hash must change when prev changes")
	}
	if bytesEqual(base, chainHash(prev, []byte(`{"action":"b"}`))) {
		t.Fatal("hash must change when payload changes")
	}
}
