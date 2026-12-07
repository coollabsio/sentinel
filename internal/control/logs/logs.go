// Package logs holds the redacted, bounded in-memory copy of Sentinel's own
// logs and the fixed journald readers behind the `logs.read.v1` command.
package logs

import (
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// ReadMaxLimit is the largest number of events one read returns.
const ReadMaxLimit uint32 = 500

const (
	bufferMaxEvents    = 2_000
	bufferMaxBytes     = 1024 * 1024
	eventOverheadBytes = 64
	messageMaxBytes    = 4 * 1024
	fieldValueMaxBytes = 1024
	maxFields          = 16
	journalTimeout     = 8 * time.Second
)

var sentinelLogs = &buffer{}

// buffer is a bounded queue of log events. The oldest events are dropped
// once either the event or the approximate byte limit is reached.
type buffer struct {
	mu     sync.Mutex
	events []bufferedEvent
	bytes  int
}

type bufferedEvent struct {
	event *controlv1.LogEvent
	size  int
}

func (b *buffer) push(event *controlv1.LogEvent) {
	size := eventOverheadBytes + len(event.Level) + len(event.Component) + len(event.Message)
	for name, value := range event.Fields {
		size += len(name) + len(value)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.events) > 0 && (len(b.events) >= bufferMaxEvents || b.bytes+size > bufferMaxBytes) {
		b.bytes -= b.events[0].size
		b.events[0] = bufferedEvent{}
		b.events = b.events[1:]
	}
	b.bytes += size
	b.events = append(b.events, bufferedEvent{event, size})
}

// newest returns copies of the newest limit events, oldest first, and
// whether older events were left out.
func (b *buffer) newest(limit int) ([]*controlv1.LogEvent, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	skip := max(len(b.events)-limit, 0)
	events := make([]*controlv1.LogEvent, 0, len(b.events)-skip)
	for _, entry := range b.events[skip:] {
		events = append(events, proto.Clone(entry.event).(*controlv1.LogEvent))
	}
	return events, skip > 0
}

// Read returns the newest limit events of source, oldest first, and whether
// older events were left out. The error text is a message for Flux.
func Read(source controlv1.LogSource, limit uint32) ([]*controlv1.LogEvent, bool, error) {
	lines := int(min(max(limit, 1), ReadMaxLimit))
	switch source {
	case controlv1.LogSource_LOG_SOURCE_SENTINEL:
		events, truncated := sentinelLogs.newest(lines)
		return events, truncated, nil
	case controlv1.LogSource_LOG_SOURCE_CORROSION:
		return readJournal("corrosion.service", lines)
	case controlv1.LogSource_LOG_SOURCE_DISCOVERY_DNS:
		return readJournal("coolify-discovery-dns.service", lines)
	default:
		return nil, false, errors.New("The log source is invalid.")
	}
}

func journalArgs(unit string, lines int) []string {
	return []string{"--unit", unit, "--no-pager", "--quiet", "--output", "json", "--lines", strconv.Itoa(lines)}
}

func readJournal(unit string, limit int) ([]*controlv1.LogEvent, bool, error) {
	// One extra line tells whether older entries exist.
	output, err := host.OutputWithTimeout(exec.Command("journalctl", journalArgs(unit, limit+1)...), journalTimeout)
	if errors.Is(err, host.ErrTimedOut) {
		return nil, false, errors.New("journalctl timed out.")
	}
	if err != nil {
		return nil, false, nil
	}
	events, truncated := parseJournal(output.Stdout, unit, limit)
	return events, truncated, nil
}

// parseJournal parses `journalctl --output json` lines. Lines that are not
// JSON objects (such as "-- No entries --") are ignored.
func parseJournal(output []byte, unit string, limit int) ([]*controlv1.LogEvent, bool) {
	component := strings.TrimSuffix(unit, ".service")
	var events []*controlv1.LogEvent
	for line := range strings.SplitSeq(string(output), "\n") {
		var entry map[string]json.RawMessage
		if !utf8.ValidString(line) || json.Unmarshal([]byte(line), &entry) != nil || entry == nil {
			continue
		}
		var timestamp int64
		if value, ok := journalString(entry, "__REALTIME_TIMESTAMP"); ok {
			if micros, err := strconv.ParseInt(value, 10, 64); err == nil {
				timestamp = micros / 1_000
			}
		}
		level := "info"
		if value, ok := journalString(entry, "PRIORITY"); ok {
			if priority, ok := parseU8(value); ok {
				switch {
				case priority <= 3:
					level = "error"
				case priority == 4:
					level = "warn"
				case priority == 7:
					level = "debug"
				}
			}
		}
		var fields map[string]string
		if pid, ok := journalString(entry, "_PID"); ok {
			fields = map[string]string{"_PID": pid}
		}
		message, _ := journalString(entry, "MESSAGE")
		events = append(events, &controlv1.LogEvent{
			TimestampUnixMs: timestamp,
			Level:           level,
			Component:       component,
			Message:         truncate(redactText(message), messageMaxBytes),
			Fields:          fields,
		})
	}
	skip := max(len(events)-limit, 0)
	return events[skip:], skip > 0
}

// journalString reads a journald field, which is a string, or an array of
// bytes when it is not valid UTF-8.
func journalString(entry map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := entry[name]
	if !ok {
		return "", false
	}
	var text string
	if json.Unmarshal(raw, &text) == nil && !strings.HasPrefix(strings.TrimSpace(string(raw)), "null") {
		return text, true
	}
	var values []any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if decoder.Decode(&values) != nil || values == nil {
		return "", false
	}
	bytes := make([]byte, len(values))
	for i, value := range values {
		number, isNumber := value.(json.Number)
		parsed, err := strconv.ParseUint(string(number), 10, 8)
		if !isNumber || err != nil {
			return "", false
		}
		bytes[i] = byte(parsed)
	}
	return host.Lossy(bytes), true
}

// parseU8 parses a decimal like Rust's u8::from_str (an optional "+", then
// digits).
func parseU8(value string) (uint8, bool) {
	parsed, err := strconv.ParseUint(strings.TrimPrefix(value, "+"), 10, 8)
	return uint8(parsed), err == nil
}
