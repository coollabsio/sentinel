package logs

import (
	"context"
	"log/slog"
	"runtime"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// LevelTrace is the slog level of tracing's TRACE, below slog.LevelDebug.
const LevelTrace = slog.LevelDebug - 4

// TargetKey is the top-level attribute that names the component of an
// event, as a tracing target does. Without it, the component is derived
// from the package of the caller: "control::host" for
// internal/control/host, "sentinel" for package main.
const TargetKey = "target"

const modulePrefix = "github.com/coollabsio/sentinel/"

// Handler passes records to next and copies redacted, bounded events into
// Sentinel's log buffer. Enabled is next's, so the buffer holds the events
// that next accepts: put a filter that drops records in Handle outside this
// handler, not inside next.
func Handler(next slog.Handler) slog.Handler {
	return &handler{next: next, buffer: sentinelLogs}
}

type handler struct {
	next   slog.Handler
	buffer *buffer
	// bound are the attributes of WithAttrs, each with the group prefix it
	// was added under.
	bound  []boundAttr
	prefix string
}

type boundAttr struct {
	prefix string
	attr   slog.Attr
}

func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *handler) Handle(ctx context.Context, record slog.Record) error {
	event := eventVisitor{}
	for _, bound := range h.bound {
		event.visit(bound.prefix, bound.attr)
	}
	event.message = record.Message
	record.Attrs(func(attr slog.Attr) bool {
		event.visit(h.prefix, attr)
		return true
	})
	if !event.hasTarget {
		event.target = componentOf(record.PC)
	}
	timestamp := record.Time.UnixMilli()
	if record.Time.IsZero() {
		timestamp = host.NowMillis()
	}
	h.buffer.push(&controlv1.LogEvent{
		TimestampUnixMs: timestamp,
		Level:           levelName(record.Level),
		Component:       host.Lossy([]byte(event.target)),
		Message:         truncate(redactText(host.Lossy([]byte(event.message))), messageMaxBytes),
		Fields:          event.fields,
	})
	return h.next.Handle(ctx, record)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	bound := append([]boundAttr(nil), h.bound...)
	for _, attr := range attrs {
		bound = append(bound, boundAttr{h.prefix, attr})
	}
	return &handler{next: h.next.WithAttrs(attrs), buffer: h.buffer, bound: bound, prefix: h.prefix}
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &handler{next: h.next.WithGroup(name), buffer: h.buffer, bound: h.bound, prefix: h.prefix + name + "."}
}

type eventVisitor struct {
	message   string
	target    string
	hasTarget bool
	fields    map[string]string
}

// visit records one attribute as tracing's visitor records a field. Groups
// flatten into dotted names.
func (v *eventVisitor) visit(prefix string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		if attr.Key != "" {
			prefix += attr.Key + "."
		}
		for _, member := range attr.Value.Group() {
			v.visit(prefix, member)
		}
		return
	}
	name, value := prefix+attr.Key, attr.Value.String()
	switch {
	case name == TargetKey:
		v.target, v.hasTarget = value, true
		return
	case name == "message":
		v.message = value
		return
	case len(v.fields) >= maxFields:
		return
	}
	if isSecretName(name) {
		value = redacted
	} else {
		value = truncate(redactText(host.Lossy([]byte(value))), fieldValueMaxBytes)
	}
	if v.fields == nil {
		v.fields = map[string]string{}
	}
	v.fields[host.Lossy([]byte(name))] = value
}

func levelName(level slog.Level) string {
	switch {
	case level >= slog.LevelError:
		return "error"
	case level >= slog.LevelWarn:
		return "warn"
	case level >= slog.LevelInfo:
		return "info"
	case level >= slog.LevelDebug:
		return "debug"
	default:
		return "trace"
	}
}

// componentOf names the package of the function at pc the way a tracing
// target names a Rust module: "internal/control/host" is "control::host",
// package main is "sentinel", and other modules keep their import path.
func componentOf(pc uintptr) string {
	if pc == 0 {
		return ""
	}
	frame, _ := runtime.CallersFrames([]uintptr{pc}).Next()
	function := frame.Function
	slash := strings.LastIndexByte(function, '/') + 1
	pkg := function
	if dot := strings.IndexByte(function[slash:], '.'); dot >= 0 {
		pkg = function[:slash+dot]
	}
	if pkg == "main" {
		return "sentinel"
	}
	path, ok := strings.CutPrefix(pkg, modulePrefix)
	if !ok {
		return pkg
	}
	path = strings.TrimPrefix(strings.TrimPrefix(path, "internal/"), "cmd/")
	return strings.ReplaceAll(path, "/", "::")
}
