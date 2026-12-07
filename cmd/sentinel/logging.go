package main

import (
	"context"
	"io"
	"log/slog"
	"math"
	"os"
	"runtime"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/logs"
)

// debugLogFilter is the filter when RUST_LOG is unset and DEBUG=true. It
// enables debug logs for Sentinel's own packages only: dependency debug
// logs can hold Docker API responses with container environments.
const debugLogFilter = "info,sentinel=debug,api=debug,collector=debug,config=debug," +
	"control=debug,docker=debug,logarchive=debug,push=debug,store=debug,traffic=debug"

func defaultLogFilter(debug bool) string {
	if debug {
		return debugLogFilter
	}
	return "info"
}

const levelOff = slog.Level(math.MaxInt32)

// logDirective is one tracing EnvFilter directive: events whose target
// starts with target log at level and above. An empty target matches all.
type logDirective struct {
	target string
	level  slog.Level
}

// logFilter is the subset of tracing's EnvFilter syntax that Sentinel uses:
// comma-separated "level" and "target=level" directives. The directive with
// the longest matching target decides.
type logFilter []logDirective

func parseLogFilter(spec string) (logFilter, bool) {
	var filter logFilter
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		target, levelName, hasLevel := strings.Cut(part, "=")
		if !hasLevel {
			if level, ok := parseLevel(part); ok {
				filter = append(filter, logDirective{level: level})
				continue
			}
			target, levelName = part, "trace"
		}
		level, ok := parseLevel(levelName)
		if !ok || strings.ContainsAny(target, "[]{}") {
			return nil, false
		}
		filter = append(filter, logDirective{target: target, level: level})
	}
	return filter, true
}

func parseLevel(name string) (slog.Level, bool) {
	switch strings.ToLower(name) {
	case "trace":
		return logs.LevelTrace, true
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	case "off":
		return levelOff, true
	}
	return 0, false
}

func (f logFilter) enabled(target string, level slog.Level) bool {
	min, matched := levelOff, -1
	for _, d := range f {
		if strings.HasPrefix(target, d.target) && len(d.target) > matched {
			min, matched = d.level, len(d.target)
		}
	}
	return level >= min
}

func (f logFilter) lowest() slog.Level {
	lowest := levelOff
	for _, d := range f {
		lowest = min(lowest, d.level)
	}
	return lowest
}

// logFilterFromEnv reads RUST_LOG like EnvFilter::try_from_default_env:
// unset or invalid gives the default filter, and set but empty logs nothing.
func logFilterFromEnv(debug bool) logFilter {
	if spec, set := os.LookupEnv("RUST_LOG"); set {
		if filter, ok := parseLogFilter(spec); ok {
			return filter
		}
	}
	filter, _ := parseLogFilter(defaultLogFilter(debug))
	return filter
}

// setupLogging sends every log record that passes the filter to w and to
// the redacted buffer behind logs.read.v1, so both hold the same events.
func setupLogging(w io.Writer, filter logFilter) {
	output := slog.NewTextHandler(w, &slog.HandlerOptions{Level: logs.LevelTrace})
	slog.SetDefault(slog.New(&filterHandler{filter: filter, next: logs.Handler(output)}))
}

// filterHandler drops records whose target the filter disables. The target
// is the "target" attribute when a record has one, else the package of
// the caller named like a Rust module ("control::host", "sentinel" for
// package main).
type filterHandler struct {
	filter logFilter
	target string
	next   slog.Handler
}

func (h *filterHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.filter.lowest() && h.next.Enabled(ctx, level)
}

func (h *filterHandler) Handle(ctx context.Context, record slog.Record) error {
	target := h.target
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == logs.TargetKey {
			target = attr.Value.String()
			return false
		}
		return true
	})
	if target == "" {
		target = component(record.PC)
	}
	if !h.filter.enabled(target, record.Level) {
		return nil
	}
	return h.next.Handle(ctx, record)
}

func (h *filterHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	target := h.target
	for _, attr := range attrs {
		if attr.Key == logs.TargetKey {
			target = attr.Value.String()
		}
	}
	return &filterHandler{filter: h.filter, target: target, next: h.next.WithAttrs(attrs)}
}

func (h *filterHandler) WithGroup(name string) slog.Handler {
	return &filterHandler{filter: h.filter, target: h.target, next: h.next.WithGroup(name)}
}

const modulePrefix = "github.com/coollabsio/sentinel/"

// component names the package of the function at pc as the log buffer
// does: internal/control/host is "control::host", package main "sentinel".
func component(pc uintptr) string {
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
