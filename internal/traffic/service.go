package traffic

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/parser"
)

// The service tails the access log, parses, enriches, aggregates and
// flushes. Input and storage failures are logged and skipped so traffic
// analytics cannot take down the agent.

const (
	defaultWindowMS = 60_000
	// defaultPollInterval is how often new access-log lines are drained.
	defaultPollInterval = 250 * time.Millisecond
	// defaultFlushCheckInterval re-checks the window boundary, so a closed
	// window is flushed within a second.
	defaultFlushCheckInterval = time.Second
	// openRetryInitial and openRetryMax bound the doubling delay between
	// access-log open attempts when the open at startup failed.
	openRetryInitial = time.Second
	openRetryMax     = 30 * time.Second
	// uaCacheCap is the User-Agent parse cache size.
	uaCacheCap = 1024
)

// bucketOf floors tsMs to its windowMS-wide bucket; windowMS exists only so
// tests can run a window cycle in milliseconds.
func bucketOf(tsMs, windowMS int64) int64 {
	if windowMS <= 0 {
		return BucketOf(tsMs)
	}
	return (tsMs / windowMS) * windowMS
}

func nowMS() int64 { return max(time.Now().UnixMilli(), 0) }

// nextOpenRetryDelay doubles current, capped at max: 1s, 2s, 4s, ... 30s.
func nextOpenRetryDelay(current, maxDelay time.Duration) time.Duration {
	return min(current*2, maxDelay)
}

// parseProxyType resolves TRAFFIC_PROXY_TYPE; an unrecognized value degrades
// to auto-detection rather than failing startup.
func parseProxyType(s string) parser.ProxyType {
	switch {
	case strings.EqualFold(s, "traefik"):
		return parser.Traefik
	case strings.EqualFold(s, "caddy"):
		return parser.Caddy
	}
	if !strings.EqualFold(s, "auto") {
		slog.Warn("unrecognized TRAFFIC_PROXY_TYPE, falling back to auto-detection", "proxy_type", s)
	}
	return parser.Auto
}

// errKind classifies an open error the way the retry loop compares them.
func errKind(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return syscall.EIO
}

// Service is the traffic-analytics ingestion service.
type Service struct {
	store         *store.AnalyticsStore
	accessLogPath string
	// tailer is nil until the access log opens.
	tailer *Tailer
	// lastOpenErr is the kind of the last failed open, 0 once open.
	lastOpenErr        syscall.Errno
	openRetryInitial   time.Duration
	openRetryMax       time.Duration
	enricher           *Enricher
	aggregator         *Aggregator
	proxy              parser.ProxyType
	excludedUserAgents []string
	sampleThreshold    uint32
	windowMS           int64
	pollInterval       time.Duration
	flushCheckInterval time.Duration
	currentBucket      int64
	sampleSec          int64
	sampleCount        uint32
	// dropped counts lines skipped: undetectable, unparseable or sampled away.
	dropped   atomic.Uint64
	excluded  atomic.Uint64
	processed atomic.Uint64
}

// NewService builds the service with the production cadence. It never
// fails: if the access log cannot be opened now, Run retries with a backoff.
func NewService(cfg *config.Config, s *store.AnalyticsStore, geo GeoLookup) *Service {
	return newServiceWithIntervals(cfg, s, geo, defaultWindowMS, defaultPollInterval, defaultFlushCheckInterval)
}

func newServiceWithIntervals(cfg *config.Config, s *store.AnalyticsStore, geo GeoLookup, windowMS int64, poll, flushCheck time.Duration) *Service {
	deleteDisallowedIPs(s, cfg.Traffic.IPMode)
	deleteDisallowedCities(s, cfg.Traffic.IPMode)

	path := cfg.Traffic.AccessLogPath
	svc := &Service{
		store:              s,
		accessLogPath:      path,
		openRetryInitial:   openRetryInitial,
		openRetryMax:       openRetryMax,
		enricher:           NewEnricher(geo, uaCacheCap),
		aggregator:         NewAggregator(int(cfg.Traffic.TopN), cfg.Traffic.IPMode),
		proxy:              parseProxyType(cfg.Traffic.ProxyType),
		excludedUserAgents: cfg.Traffic.ExcludedUserAgents,
		sampleThreshold:    cfg.Traffic.SampleThreshold,
		windowMS:           windowMS,
		pollInterval:       poll,
		flushCheckInterval: flushCheck,
		currentBucket:      bucketOf(nowMS(), windowMS),
	}
	tailer, err := OpenTailer(path)
	if err != nil {
		slog.Warn("proxy access log cannot be opened; traffic ingest waits and retries "+
			"(check that the proxy log directory is mounted and JSON access logging is on)",
			"error", err, "path", path, "retry_secs", int64(openRetryInitial/time.Second))
		svc.lastOpenErr = errKind(err)
	} else {
		svc.tailer = tailer
	}
	slog.Info("traffic service ready", "path", path, "proxy", svc.proxy,
		"topn", cfg.Traffic.TopN, "sample_threshold", cfg.Traffic.SampleThreshold,
		"waiting_for_access_log", svc.tailer == nil)
	return svc
}

// Run tails until ctx is done, then drains, flushes the partial window and
// returns. Every failure is logged and stepped over.
func (s *Service) Run(ctx context.Context) {
	if s.tailer == nil && !s.waitForAccessLog(ctx) {
		slog.Info("traffic service stopped before the access log opened")
		return
	}
	defer s.tailer.Close()

	s.currentBucket = bucketOf(nowMS(), s.windowMS)
	poll := time.NewTicker(s.pollInterval)
	defer poll.Stop()
	flushCheck := time.NewTicker(s.flushCheckInterval)
	defer flushCheck.Stop()

	var lines [][]byte
	var loggedDropped uint64
	// Like tokio intervals, both timers fire once at the start.
	lines = s.drainOnce(lines)
	loggedDropped = s.checkFlush(loggedDropped)
	for {
		select {
		case <-ctx.Done():
			// One last drain: lines appended since the last poll would
			// otherwise be lost.
			s.drainOnce(lines)
			bucket := s.currentBucket
			s.flush(s.aggregator.TakeRollup(bucket), bucket)
			slog.Info("traffic service stopped", "processed", s.processed.Load(), "dropped", s.dropped.Load(), "excluded", s.excluded.Load())
			return
		case <-poll.C:
			lines = s.drainOnce(lines)
		case <-flushCheck.C:
			loggedDropped = s.checkFlush(loggedDropped)
		}
	}
}

func (s *Service) checkFlush(loggedDropped uint64) uint64 {
	if closed, ok := s.takeClosedBucket(bucketOf(nowMS(), s.windowMS)); ok {
		s.flush(s.aggregator.TakeRollup(closed), closed)
	}
	if dropped := s.dropped.Load(); dropped != loggedDropped {
		slog.Warn("traffic lines skipped (unparseable, undetectable, or sampled away)",
			"dropped", dropped, "processed", s.processed.Load())
		return dropped
	}
	return loggedDropped
}

// waitForAccessLog retries the open with a doubling backoff until it
// succeeds (true) or ctx is done (false). Every error kind is retried: a
// permission or mount problem can be fixed while Sentinel runs. After a
// NotFound the file did not exist moments ago, so it is read from offset 0;
// after any other error it may hold old history, so it opens at EOF.
func (s *Service) waitForAccessLog(ctx context.Context) bool {
	started := time.Now()
	delay := s.openRetryInitial
	attempts := uint32(1)
	timer := time.NewTimer(delay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}

		attempts++
		fromStart := s.lastOpenErr == syscall.ENOENT
		tailer, err := openAccessLog(s.accessLogPath, fromStart)
		if err == nil {
			slog.Info("proxy access log opened; traffic ingest started",
				"path", s.accessLogPath, "attempts", attempts,
				"waited_secs", int64(time.Since(started)/time.Second), "from_start", fromStart)
			s.tailer = tailer
			s.lastOpenErr = 0
			return true
		}
		delay = nextOpenRetryDelay(delay, s.openRetryMax)
		kind := errKind(err)
		if kind != s.lastOpenErr {
			slog.Warn("proxy access log still cannot be opened; retrying", "error", err,
				"path", s.accessLogPath, "attempts", attempts, "next_retry_secs", int64(delay/time.Second))
		} else {
			slog.Debug("proxy access log still cannot be opened", "error", err,
				"attempts", attempts, "next_retry_secs", int64(delay/time.Second))
		}
		s.lastOpenErr = kind
		timer.Reset(delay)
	}
}

func openAccessLog(path string, fromStart bool) (*Tailer, error) {
	if fromStart {
		return OpenTailerFromStart(path)
	}
	return OpenTailer(path)
}

// drainOnce folds in whatever the tailer has. A poll error is logged; the
// next poll resumes where this one stopped.
func (s *Service) drainOnce(lines [][]byte) [][]byte {
	lines = lines[:0]
	if s.tailer != nil {
		var err error
		if lines, err = s.tailer.PollLines(lines); err != nil {
			slog.Warn("access log poll failed", "error", err)
		}
	}
	for _, line := range lines {
		s.processLine(line)
	}
	clear(lines)
	return lines[:0]
}

// takeClosedBucket adopts bucketNow and returns the bucket open until now
// when they differ. `!=`, not `>`: a backward clock step must still close
// the window, or none would ever close again.
func (s *Service) takeClosedBucket(bucketNow int64) (int64, bool) {
	if bucketNow == s.currentBucket {
		return 0, false
	}
	closed := s.currentBucket
	s.currentBucket = bucketNow
	return closed, true
}

// processLine detects (once), parses, filters, samples, enriches and records a line.
func (s *Service) processLine(line []byte) {
	proxy := s.proxy
	if proxy == parser.Auto {
		detected, ok := parser.Detect(line)
		if !ok {
			// A malformed first line must not decide the format.
			s.dropped.Add(1)
			return
		}
		slog.Info("detected proxy access-log format", "detected", detected)
		s.proxy = detected
		proxy = detected
	}

	ev, ok := parser.ParseLine(proxy, line)
	if !ok {
		s.dropped.Add(1)
		return
	}
	if ev.UserAgent != nil && len(s.excludedUserAgents) != 0 {
		userAgent := strings.ToLower(*ev.UserAgent)
		for _, pattern := range s.excludedUserAgents {
			if strings.Contains(userAgent, pattern) {
				s.excluded.Add(1)
				return
			}
		}
	}
	if !s.admitSample() {
		s.dropped.Add(1)
		return
	}
	en := s.enricher.Enrich(&ev)
	s.aggregator.Record(&ev, &en)
	s.processed.Add(1)
}

// admitSample hard-caps recorded events per wall-clock second at
// sampleThreshold (0 disables it), with no RNG.
func (s *Service) admitSample() bool {
	if s.sampleThreshold == 0 {
		return true
	}
	if sec := nowMS() / 1000; sec != s.sampleSec {
		s.sampleSec = sec
		s.sampleCount = 0
	}
	if s.sampleCount >= s.sampleThreshold {
		return false
	}
	s.sampleCount++
	return true
}

// deleteDisallowedIPs removes stored `ip` rows that ipMode does not allow,
// so a switch to a more private mode also removes earlier IPs.
func deleteDisallowedIPs(s *store.AnalyticsStore, ipMode config.IPMode) {
	if ipMode == config.IPModeFull {
		return
	}
	deleted, err := s.DeleteBreakdownValues("ip", func(v string) bool { return IPValueAllowed(ipMode, v) })
	switch {
	case err != nil:
		slog.Warn("deleting stored IPs failed", "error", err)
	case deleted > 0:
		slog.Info("deleted stored IPs not allowed by TRAFFIC_IP_MODE", "deleted", deleted, "ip_mode", ipModeDebug(ipMode))
	}
}

// deleteDisallowedCities removes stored `city` rows in off mode, which
// records no city. Their coordinates go on the next retention pass.
func deleteDisallowedCities(s *store.AnalyticsStore, ipMode config.IPMode) {
	if ipMode != config.IPModeOff {
		return
	}
	deleted, err := s.DeleteBreakdownValues("city", func(string) bool { return false })
	switch {
	case err != nil:
		slog.Warn("deleting stored cities failed", "error", err)
	case deleted > 0:
		slog.Info("deleted stored cities not allowed by TRAFFIC_IP_MODE", "deleted", deleted, "ip_mode", ipModeDebug(ipMode))
	}
}

// ipModeDebug is Rust's `{:?}` of IpMode, for log parity.
func ipModeDebug(m config.IPMode) string {
	switch m {
	case config.IPModeAnonymized:
		return "Anonymized"
	case config.IPModeOff:
		return "Off"
	default:
		return "Full"
	}
}

// flush writes one drained window. A failure is logged and dropped: losing
// a minute of analytics beats taking the agent down.
func (s *Service) flush(r WindowRollup, bucket int64) {
	if len(r.Stats) == 0 && len(r.Paths) == 0 && len(r.Breakdown) == 0 {
		return
	}
	if err := s.store.FlushWindowWithCoords(r.Stats, r.Paths, r.Breakdown, r.CityCoords); err != nil {
		slog.Warn("traffic window flush failed", "error", err, "bucket", bucket)
		return
	}
	slog.Debug("traffic window flushed", "bucket", bucket,
		"stats", len(r.Stats), "paths", len(r.Paths), "breakdown", len(r.Breakdown))
}
