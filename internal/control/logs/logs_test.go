package logs

import (
	"fmt"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestLogBufferKeepsTheNewestEventsWithinItsLimits(t *testing.T) {
	buf := &buffer{}
	for index := range int64(2_100) {
		buf.push(&controlv1.LogEvent{TimestampUnixMs: index, Level: "info", Message: fmt.Sprintf("event %d", index)})
	}
	events, truncated := buf.newest(3)
	if !truncated {
		t.Fatal("newest(3) of 2,000 events is not truncated")
	}
	if got := timestamps(events); !slices.Equal(got, []int64{2_097, 2_098, 2_099}) {
		t.Fatalf("newest(3) = %v", got)
	}
	events, _ = buf.newest(math.MaxInt)
	if len(events) != 2_000 || events[0].TimestampUnixMs != 100 {
		t.Fatalf("kept %d events, oldest %d", len(events), events[0].TimestampUnixMs)
	}

	buf = &buffer{}
	for index := range int64(400) {
		buf.push(&controlv1.LogEvent{TimestampUnixMs: index, Message: strings.Repeat("x", 4*1024)})
	}
	events, _ = buf.newest(math.MaxInt)
	if len(events) >= 400 || len(events) <= 200 {
		t.Fatalf("kept %d events", len(events))
	}
	if last := events[len(events)-1].TimestampUnixMs; last != 399 {
		t.Fatalf("newest event = %d", last)
	}
	total := 0
	for _, event := range events {
		total += len(event.Message)
	}
	if total > 1024*1024 {
		t.Fatalf("kept %d message bytes", total)
	}

	events, truncated = (&buffer{}).newest(10)
	if len(events) != 0 || truncated {
		t.Fatalf("empty buffer = %v, %v", events, truncated)
	}
}

func TestRedactsSecretsFromLogText(t *testing.T) {
	jwt := "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJzZXJ2ZXItMSJ9.c2lnbmF0dXJlLXZhbHVl"
	for _, c := range []struct{ input, expected string }{
		{"Authorization: Bearer abc.def-123", "Authorization: Bearer [redacted]"},
		{"sent bearer s3cr3t now", "sent bearer [redacted] now"},
		{"credential " + jwt + ".", "credential [redacted]."},
		{`token=abc123 password="hunter 2" user=root`, "token=[redacted] password=[redacted] user=root"},
		{"https://host/cb?api_key=abc&x=1", "https://host/cb?api_key=[redacted]&x=1"},
		{"authorization=Bearer abc123 next", "authorization=[redacted] next"},
		{"DB_PASSWORD=pw, COOKIE=c; ENVIRONMENT=prod", "DB_PASSWORD=[redacted], COOKIE=[redacted]; ENVIRONMENT=[redacted]"},
		{"Sentinel 1.0.2 connected to flux.coolify.io with id=42", "Sentinel 1.0.2 connected to flux.coolify.io with id=42"},
		{"bearer", "bearer"},
		{"überbearer token", "überbearer token"},
	} {
		if got := redactText(c.input); got != c.expected {
			t.Errorf("redactText(%q) = %q, want %q", c.input, got, c.expected)
		}
	}
	if !isSecretName("private_key") || !isSecretName("X-Auth-Token") || isSecretName("connection_id") {
		t.Fatal("isSecretName classifies the names wrongly")
	}
}

func TestLogLayerRecordsRedactedBoundedEventsThatPassTheFilter(t *testing.T) {
	buf := &buffer{}
	next := slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})
	logger := slog.New(&handler{next: next, buffer: buf})

	logger.Debug("filtered out")
	logger.Info(fmt.Sprintf("connected with password=%s", "hunter2"),
		TargetKey, "control::connection",
		"token", "abc",
		"transport", "Tls",
		"long", strings.Repeat("y", 5_000))
	logger.Warn(strings.Repeat("z", 10_000))
	many := make([]any, 0, 36)
	for i := range 18 {
		many = append(many, fmt.Sprintf("f%d", i), i)
	}
	logger.Error("many fields", many...)

	events, truncated := buf.newest(10)
	if truncated || len(events) != 3 {
		t.Fatalf("recorded %d events, truncated %v", len(events), truncated)
	}
	event := events[0]
	for _, c := range [][2]string{
		{event.Level, "info"},
		{event.Component, "control::connection"},
		{event.Message, "connected with password=[redacted]"},
		{event.Fields["token"], "[redacted]"},
		{event.Fields["transport"], "Tls"},
		{events[1].Level, "warn"},
		{events[2].Level, "error"},
	} {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[0], c[1])
		}
	}
	if _, ok := event.Fields[TargetKey]; ok {
		t.Error("the target is recorded as a field")
	}
	if len(event.Fields["long"]) != 1024 || event.TimestampUnixMs <= 0 {
		t.Errorf("long field has %d bytes, timestamp %d", len(event.Fields["long"]), event.TimestampUnixMs)
	}
	if len(events[1].Message) != 4*1024 || len(events[2].Fields) != 16 {
		t.Errorf("message has %d bytes, %d fields", len(events[1].Message), len(events[2].Fields))
	}
}

func TestHandlerNamesTheComponentAfterTheCallerPackage(t *testing.T) {
	buf := &buffer{}
	logger := slog.New(&handler{next: slog.NewTextHandler(io.Discard, nil), buffer: buf}).
		With("api_token", "abc").
		WithGroup("request").
		With("id", 7)
	logger.Info("served", slog.Group("peer", "addr", "10.0.0.1"))

	events, _ := buf.newest(1)
	event := events[0]
	if event.Component != "control::logs" {
		t.Errorf("component = %q", event.Component)
	}
	want := map[string]string{"api_token": "[redacted]", "request.id": "7", "request.peer.addr": "10.0.0.1"}
	if fmt.Sprint(event.Fields) != fmt.Sprint(want) {
		t.Errorf("fields = %v, want %v", event.Fields, want)
	}
}

func TestBuildsFixedShellFreeJournalctlArguments(t *testing.T) {
	want := []string{"--unit", "corrosion.service", "--no-pager", "--quiet", "--output", "json", "--lines", "11"}
	if got := journalArgs("corrosion.service", 11); !slices.Equal(got, want) {
		t.Fatalf("journalArgs = %q", got)
	}
}

func TestParsesJournaldJsonOutput(t *testing.T) {
	output := "-- No entries --\n" +
		`{"__REALTIME_TIMESTAMP":"1700000000000001","PRIORITY":"6","MESSAGE":"first","_PID":"10"}` + "\n" +
		`{"__REALTIME_TIMESTAMP":"1700000001000000","PRIORITY":"3","MESSAGE":"failed token=abc","_PID":"10"}` + "\n" +
		`{"__REALTIME_TIMESTAMP":"1700000002000000","PRIORITY":"4","MESSAGE":[104,105,255]}` + "\n" +
		`{"__REALTIME_TIMESTAMP":"1700000003000000","PRIORITY":"7","MESSAGE":"debug"}` + "\n" +
		`{"__REALTIME_TIMESTAMP":"1700000004000000","MESSAGE":"no priority"}` + "\n"

	events, truncated := parseJournal([]byte(output), "coolify-discovery-dns.service", 4)

	if !truncated || len(events) != 4 {
		t.Fatalf("parsed %d events, truncated %v", len(events), truncated)
	}
	if events[0].TimestampUnixMs != 1_700_000_001_000 {
		t.Errorf("timestamp = %d", events[0].TimestampUnixMs)
	}
	for _, c := range [][2]string{
		{events[0].Level, "error"},
		{events[0].Message, "failed token=[redacted]"},
		{events[0].Component, "coolify-discovery-dns"},
		{events[0].Fields["_PID"], "10"},
		{events[1].Level, "warn"},
		{events[1].Message, "hi�"},
		{events[2].Level, "debug"},
		{events[3].Level, "info"},
	} {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[0], c[1])
		}
	}
	if len(events[1].Fields) != 0 {
		t.Errorf("fields = %v", events[1].Fields)
	}

	events, truncated = parseJournal(nil, "corrosion.service", 10)
	if len(events) != 0 || truncated {
		t.Fatalf("empty output = %v, %v", events, truncated)
	}
}

func timestamps(events []*controlv1.LogEvent) []int64 {
	out := make([]int64, len(events))
	for i, event := range events {
		out[i] = event.TimestampUnixMs
	}
	return out
}
