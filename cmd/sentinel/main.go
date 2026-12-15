// Command sentinel collects server and container metrics, serves them over
// HTTP and pushes them to Coolify. With the discovery-dns subcommand it is
// the private discovery DNS server of a cluster Node instead.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/joho/godotenv"

	"github.com/coollabsio/sentinel/internal/api"
	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/all"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/logarchive"
	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic"
	"github.com/coollabsio/sentinel/internal/traffic/geoip"
)

const shutdownGrace = 5 * time.Second

// releaseMemoryPeriod is how often Sentinel gives its free heap and the page
// cache of its files back to the kernel.
const releaseMemoryPeriod = time.Minute

func main() {
	parsed, exit := parseCLI(os.Args[1:])
	if exit != nil {
		fmt.Fprint(os.Stdout, exit.stdout)
		fmt.Fprint(os.Stderr, exit.stderr)
		os.Exit(exit.code)
	}
	if args := parsed.discoveryDNS; args != nil {
		if err := runDiscoveryDNS(args.bind, args.zone, args.corrosionConfig); err != nil {
			fmt.Fprintf(os.Stderr, "sentinel discovery-dns: %s\n", err)
			os.Exit(1)
		}
		return
	}
	limitRuntime()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "sentinel: %s\n", err)
		os.Exit(1)
	}
}

// loadDotenv loads ".env" from the working directory only, without
// overriding variables that are already set.
func loadDotenv() {
	if _, err := os.Stat(".env"); err != nil {
		fmt.Println("sentinel: no .env file found, skipping load")
		return
	}
	if err := godotenv.Load(".env"); err != nil {
		fmt.Fprintf(os.Stderr, "sentinel: error loading .env file: %s\n", err)
	}
}

// developmentMode reads SENTINEL_DEVELOPMENT. A release build defaults to
// production, as the Rust release profile did.
func developmentMode() bool {
	value, set := os.LookupEnv("SENTINEL_DEVELOPMENT")
	if !set || !utf8.ValidString(value) {
		return false
	}
	return value != "0" && !asciiEqualFold(value, "false")
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// ioError prints an OS error the way Rust prints std::io::Error, for
// example "Address already in use (os error 98)".
func ioError(err error) error {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err
	}
	text := errno.Error()
	return fmt.Errorf("%s%s (os error %d)", strings.ToUpper(text[:1]), text[1:], int(errno))
}

// bindListener binds the API listener. The default address is the
// dual-stack [::]; with IPv6 disabled that bind fails, so it falls back
// to 0.0.0.0.
func bindListener(addr netip.AddrPort) (*net.TCPListener, error) {
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil && addr.Addr().Is6() && addr.Addr().IsUnspecified() {
		v4 := netip.AddrPortFrom(netip.IPv4Unspecified(), addr.Port())
		slog.Warn("IPv6 bind failed, falling back to IPv4", "error", ioError(err), "v4", v4)
		return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(v4))
	}
	return listener, err
}

// serveStartupAPI answers /api/health and /api/version on a duplicate of
// listener while the store opens, which can run a legacy schema migration
// that takes minutes. stop makes it stop accepting and finish its open
// requests; the duplicate shares the socket, so the full API keeps it.
func serveStartupAPI(listener *net.TCPListener, version string) (stop func(), err error) {
	file, err := listener.File()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	duplicate, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = api.Serve(ctx, duplicate, api.StartupRouter(version)) }()
	return cancel, nil
}

// assignmentClient builds the control assignment client when the control
// plane is enabled. Invalid control configuration is logged and leaves
// the other services running.
func assignmentClient(enabled bool, endpoint, token, version string, controlTLS *config.ControlTLSConfig, endpointCA []*x509.Certificate, journal *store.CommandJournal) *control.AssignmentClient {
	if !enabled {
		return nil
	}
	if controlTLS == nil {
		slog.Error("Sentinel control task could not start; TLS configuration is missing")
		return nil
	}
	if endpoint == "" {
		slog.Error("Sentinel control task could not start; PUSH_ENDPOINT is missing")
		return nil
	}
	client, err := control.NewAssignmentClient(endpoint, token, version, *controlTLS, endpointCA)
	if err != nil {
		slog.Error("Sentinel control task could not start; existing services remain active", "error", err)
		return nil
	}
	return client.WithCommandJournal(journal)
}

// serviceExit is how one long-running task ended before shutdown.
type serviceExit struct {
	// control marks the control assignment task.
	control bool
	err     error
	// panicked is the recovered panic value, nil when the task returned.
	panicked any
}

// unexpectedServiceExit is the error that ends the process when a task
// stops before shutdown. Every task runs until shutdown, so a clean return
// is a failure too.
func unexpectedServiceExit(exit serviceExit) error {
	switch {
	case exit.control && exit.panicked != nil:
		return fmt.Errorf("Sentinel control task failed: task panicked with message %q", fmt.Sprint(exit.panicked))
	case exit.control:
		return errors.New("Sentinel control task stopped unexpectedly")
	case exit.panicked != nil:
		return fmt.Errorf("required service task failed: task panicked with message %q", fmt.Sprint(exit.panicked))
	case exit.err != nil:
		return exit.err
	}
	return errors.New("required service stopped unexpectedly")
}

// services runs the long-running tasks. The first one to end before
// shutdown is reported on exits.
type services struct {
	running sync.WaitGroup
	exits   chan serviceExit
}

func newServices() *services { return &services{exits: make(chan serviceExit, 1)} }

func (s *services) spawn(control bool, run func() error) {
	s.running.Add(1)
	go func() {
		defer s.running.Done()
		exit := serviceExit{control: control}
		defer func() {
			exit.panicked = recover()
			select {
			case s.exits <- exit:
			default:
			}
		}()
		exit.err = run()
	}()
}

// stopped closes when every task has returned.
func (s *services) stopped() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		s.running.Wait()
		close(done)
	}()
	return done
}

// every runs f at once and then once per period until ctx ends. A run in
// progress completes before every returns.
func every(ctx context.Context, period time.Duration, f func()) error {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		f()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// days is n days, capped at the largest time.Duration.
func days(n uint32) time.Duration {
	if uint64(n) > uint64(math.MaxInt64/(24*time.Hour)) {
		return math.MaxInt64
	}
	return time.Duration(n) * 24 * time.Hour
}

func run() error {
	loadDotenv()
	cfg, err := config.Load(developmentMode())
	if err != nil {
		return err
	}
	setupLogging(os.Stdout, logFilterFromEnv(cfg.Debug))
	slog.Info("Sentinel is starting", "version", cfg.Version)

	// An unreadable or invalid CA file stops startup: pushes would fail
	// anyway, and the error names the file.
	var endpointCA []*x509.Certificate
	if cfg.PushEndpointCaPath != "" {
		endpointCA, err = push.LoadEndpointCA(cfg.PushEndpointCaPath)
		if err != nil {
			return err
		}
		slog.Info("trusting extra CA certificates for PUSH_ENDPOINT", "path", cfg.PushEndpointCaPath, "count", len(endpointCA))
	}

	// Bind before the store opens, so a bind failure ends startup and
	// health checks answer as soon as the process is up.
	listener, err := bindListener(cfg.BindAddr)
	if err != nil {
		return ioError(err)
	}
	slog.Info("api listening", "addr", listener.Addr())
	stopStartupAPI, err := serveStartupAPI(listener, cfg.Version)
	if err != nil {
		return ioError(err)
	}

	st, err := store.Open(cfg.MetricsFile)
	if err != nil {
		return err
	}
	var journal *store.CommandJournal
	if cfg.ControlPlaneEnabled {
		journal, err = store.OpenCommandJournal(cfg.CommandJournalFile, cfg.CommandRetentionDays, cfg.CommandMaxRecords)
	} else {
		journal, err = store.OpenCommandJournalInMemory(cfg.CommandRetentionDays, cfg.CommandMaxRecords)
	}
	if err != nil {
		return err
	}

	// A traffic database that fails to open turns traffic analytics off,
	// not the agent. GeoIP and the log tail start at the end.
	var analytics *store.AnalyticsStore
	if cfg.Traffic.Enabled {
		analytics, err = store.OpenAnalytics(cfg.Traffic.AnalyticsFile)
		if err != nil {
			slog.Error("failed to open analytics database, traffic analytics disabled", "error", err, "path", cfg.Traffic.AnalyticsFile)
			analytics = nil
		}
	} else {
		slog.Info("traffic analytics disabled")
	}

	sampler := api.NewSampler(collector.NewHostSampler())
	memory := api.NewCachedMemory(sampler.SampleMemory())
	attribution := &api.Attribution{}
	pushStatus := &push.SharedStatus{}

	dockerClient, err := docker.New()
	if err != nil {
		return err
	}
	payload := push.NewPayloadBuilder(dockerClient, st, api.HostSummaryJSON)

	ctx, shutdown := context.WithCancel(context.Background())
	defer shutdown()
	tasks := newServices()

	handler := api.Router(&api.State{
		Config: cfg, Store: st, Sampler: sampler, Memory: memory,
		Analytics: analytics, GeoIPAttribution: attribution,
		PushStatus: pushStatus, Payload: payload,
	})
	tasks.spawn(false, func() error {
		if err := api.Serve(ctx, listener, handler); err != nil {
			return fmt.Errorf("API service failed: %w", err)
		}
		return nil
	})
	stopStartupAPI()

	// The memory snapshot refreshes on its own clock: /proc/meminfo can be
	// a slow FUSE read inside LXC, so requests only copy the cached value.
	tasks.spawn(false, func() error {
		return every(ctx, 500*time.Millisecond, func() { memory.Set(sampler.SampleMemory()) })
	})

	if cfg.CollectorEnabled {
		c := collector.New(cfg, st, dockerClient)
		tasks.spawn(false, func() error { c.Run(ctx); return nil })
	} else {
		slog.Info("collector disabled")
	}

	if cfg.StorageEnabled {
		c := collector.NewStorageCollector(cfg, st, dockerClient)
		tasks.spawn(false, func() error { c.Run(ctx); return nil })
	} else {
		slog.Info("storage collector disabled")
	}

	if cfg.PushURL != "" {
		pusher := push.NewPusher(cfg, cfg.PushURL, payload, pushStatus, endpointCA)
		tasks.spawn(false, func() error { pusher.Run(ctx); return nil })
	} else {
		slog.Info("push disabled, Coolify pulls /api/push-payload")
	}

	if cfg.LogArchive.Enabled {
		archive, err := logarchive.New(cfg.LogArchive)
		if err != nil {
			slog.Warn("container log archive disabled", "error", err)
		} else {
			tasks.spawn(false, func() error { archive.Run(ctx); return nil })
		}
	} else {
		slog.Info("container log archive disabled")
	}

	if client := assignmentClient(cfg.ControlPlaneEnabled, cfg.Endpoint, cfg.Token, cfg.Version, cfg.ControlTLS, endpointCA, journal); client != nil {
		tasks.spawn(true, func() error { client.Run(ctx, all.Build); return nil })
	}

	// Directories whose page cache releaseMemory drops.
	cacheDirs := []string{filepath.Dir(cfg.MetricsFile), cfg.LogArchive.Dir}

	// Retention: cleanup and downsample every hour, with one pass at startup.
	// Each pass reads the raw rows that aged since the last one, so an
	// hourly pass reads about 7 MB where a daily one read most of the file.
	retentionDays := cfg.CollectorRetentionPeriodDays
	tasks.spawn(false, func() error {
		return every(ctx, time.Hour, func() {
			deleted, collapsed, pagesReleased, commandsDeleted, err := retentionPass(st, journal, retentionDays)
			// The pass reads most of the database; drop that cache now, not at
			// the next releaseMemory tick.
			releaseMemory(cacheDirs...)
			if err != nil {
				slog.Warn("retention pass failed", "error", err)
				return
			}
			slog.Info("retention pass complete", "deleted", deleted, "collapsed", collapsed,
				"pages_released", pagesReleased, "commands_deleted", commandsDeleted, "retention_days", retentionDays)
		})
	})

	if analytics != nil {
		startTraffic(ctx, tasks, cfg, analytics, attribution)
	}

	// Sentinel does not need its files in RAM, so it gives their page cache
	// back to the kernel. A query reads from disk again, which is fast enough.
	tasks.spawn(false, func() error {
		return every(ctx, releaseMemoryPeriod, func() { releaseMemory(cacheDirs...) })
	})

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-signals:
		if sig == os.Interrupt {
			slog.Info("received interrupt")
		} else {
			slog.Info("received SIGTERM")
		}
	case exit := <-tasks.exits:
		return unexpectedServiceExit(exit)
	}
	slog.Info("shutdown signal received")
	shutdown()

	select {
	case <-tasks.stopped():
		slog.Info("all services stopped")
		closeStores(st, journal, analytics)
	case <-time.After(shutdownGrace):
		slog.Warn("shutdown grace period elapsed, exiting anyway")
	}
	return nil
}

func retentionPass(st *store.Store, journal *store.CommandJournal, retentionDays uint32) (deleted, collapsed, pagesReleased, commandsDeleted uint64, err error) {
	now := collector.NowMillis()
	if deleted, err = st.Cleanup(retentionDays, now); err != nil {
		return
	}
	if collapsed, err = st.Downsample(now); err != nil {
		return
	}
	if pagesReleased, err = st.ReleaseFreePages(); err != nil {
		return
	}
	commandsDeleted, err = journal.Cleanup(now)
	return
}

// closeStores closes the databases after every task stopped, so SQLite
// checkpoints and removes the WAL files as the Rust drop did.
func closeStores(st *store.Store, journal *store.CommandJournal, analytics *store.AnalyticsStore) {
	_ = journal.Close()
	_ = st.Close()
	if analytics != nil {
		_ = analytics.Close()
	}
}

// startTraffic starts access-log ingest, tier compaction and retention, and
// the GeoIP refresh.
func startTraffic(ctx context.Context, tasks *services, cfg *config.Config, analytics *store.AnalyticsStore, attribution *api.Attribution) {
	// GeoIP databases live next to analytics.sqlite.
	dbDir := filepath.Dir(cfg.Traffic.AnalyticsFile)

	// GeoIP never delays startup: a database left by an earlier run is
	// used as it is, and without one lookups start empty until the refresh
	// task below downloads one.
	var geo *geoip.GeoIP
	var lookup traffic.GeoLookup = traffic.NoGeo{}
	if cfg.Traffic.GeoipEnabled {
		geo = geoip.OpenCached(cfg.Traffic, dbDir)
		if geo == nil {
			geo = geoip.Empty()
		}
		lookup = geo
		publishAttribution(geo, attribution, false)
	} else {
		slog.Info("geoip disabled")
	}

	service := traffic.NewService(cfg, analytics, lookup)
	tasks.spawn(false, func() error { service.Run(ctx); return nil })

	// Compaction only touches closed coarse buckets, so the first pass at
	// startup is safe.
	topn := int(cfg.Traffic.TopN)
	tasks.spawn(false, func() error {
		return every(ctx, time.Hour, func() {
			written, err := traffic.Compact1mTo1h(analytics, collector.NowMillis(), topn)
			// Checkpoint either way: wal_checkpoint(TRUNCATE) shrinks the
			// WAL file, which the automatic checkpoint never does.
			checkpointErr := analytics.Checkpoint()
			if err != nil {
				slog.Warn("traffic 1m->1h compaction failed", "error", err)
			} else {
				slog.Info("traffic 1m->1h compaction complete", "written", written)
			}
			if checkpointErr != nil {
				slog.Warn("traffic WAL checkpoint failed", "error", checkpointErr)
			}
		})
	})

	m1Hours, h1Days, d1Days := cfg.Traffic.Retention1mHours, cfg.Traffic.Retention1hDays, cfg.Traffic.Retention1dDays
	tasks.spawn(false, func() error {
		return every(ctx, 24*time.Hour, func() {
			now := collector.NowMillis()
			written, err := traffic.Compact1hTo1d(analytics, now, topn)
			var deleted int
			if err == nil {
				deleted, err = analytics.Retention(now, m1Hours, h1Days, d1Days)
			}
			if err != nil {
				slog.Warn("traffic daily compaction/retention failed", "error", err)
				return
			}
			slog.Info("traffic 1h->1d compaction and retention complete", "written", written, "deleted", deleted)
		})
	})

	if geo != nil {
		tasks.spawn(false, func() error { refreshGeoIP(ctx, cfg.Traffic, dbDir, geo, attribution); return nil })
	}
}

// publishAttribution logs and serves the license attribution of the GeoIP
// source in use. On a refresh it also clears an attribution that no
// longer applies.
func publishAttribution(geo *geoip.GeoIP, attribution *api.Attribution, refreshed bool) {
	text, ok := geo.Attribution()
	if ok {
		slog.Info("geoip attribution", "attribution", text)
		attribution.Set(&text)
	} else if refreshed {
		attribution.Set(nil)
	}
}

// refreshGeoIP refreshes the GeoIP database every GEOIP_REFRESH_DAYS,
// first at once. While none is loaded, failed downloads retry with backoff.
// A failure never ends the task: the loaded database keeps serving.
func refreshGeoIP(ctx context.Context, settings config.TrafficSettings, dbDir string, geo *geoip.GeoIP, attribution *api.Attribution) {
	period := days(settings.GeoipRefreshDays)
	var wait time.Duration
	var failures uint32
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		refreshed, err := geo.Refresh(ctx, settings, dbDir)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err == nil && refreshed:
			slog.Info("geoip database refreshed")
			publishAttribution(geo, attribution, true)
		case err == nil:
			slog.Debug("geoip database already current")
		}
		if err == nil {
			failures = 0
		} else if failures < math.MaxUint32 {
			failures++
		}
		if geo.IsLoaded() {
			wait = period
		} else {
			wait = geoip.RetryDelay(failures, period)
		}
		if err == nil {
			continue
		}
		// While nothing is loaded only the first failure in a row warns;
		// the retries would log the same error all day.
		message := "geoip download failed, continuing without country and city enrichment"
		if geo.IsLoaded() {
			message = "geoip refresh failed, keeping the current database"
		}
		level := slog.LevelDebug
		if failures == 1 || geo.IsLoaded() {
			level = slog.LevelWarn
		}
		slog.Log(ctx, level, message, "error", err, "failures", failures, "retry_secs", int64(wait/time.Second))
	}
}
