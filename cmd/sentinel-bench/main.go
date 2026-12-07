// Command sentinel-bench is the host-side benchmark harness for the Sentinel
// HTTP API (see BENCHMARK.md).
//
// Modes:
//   - sys       print host system configuration (always included in results)
//   - latency   sequential request timing
//   - load      fixed concurrency x duration grid (throughput)
//   - stress    high concurrency, mixed traffic, ramp / burst / soak
//   - storage   collector-side storage micro-bench
//   - analytics traffic pipeline: ingest, flush, compact, query, live end-to-end
//   - suite     latency + load + stress in one run
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/version"
)

const defaultToken = "bench-token-compare"

const usage = `Benchmark harness for Sentinel HTTP API (BENCHMARK.md)

Usage: sentinel-bench [--no-sysinfo] <COMMAND> [OPTIONS]

Commands:
  sys        Print host system configuration (required section of every results file)
  latency    Sequential latency (avg / p50 / p95 / p99)
  load       Concurrent throughput grid (paths x concurrency x duration)
  stress     Stress: high concurrency, mixed endpoints, optional ramp/burst/soak
  storage    Storage-feature micro-bench: du-walk, disk sampling, store writes, downsample
  analytics  Traffic pipeline: ingest, flush, compact, query, and optional live end-to-end
  suite      Run latency + load + stress with shared target options

Options:
  --no-sysinfo  Skip printing the system-configuration banner at the start of a run
  -h, --help    Print help (also: sentinel-bench <COMMAND> --help)
  -V, --version Print version
`

// profile is the load shape of the stress and analytics stress phases.
type profile int

const (
	// profileMixed is steady mixed traffic at fixed concurrency (default).
	profileMixed profile = iota
	// profileRamp ramps linearly from 1 to peak concurrency over the duration.
	profileRamp
	// profileBurst alternates 2s at peak and 2s idle.
	profileBurst
	// profileSoak is mixed, intended for long runs.
	profileSoak
)

var profileNames = [...]string{"mixed", "ramp", "burst", "soak"}

// String is the Debug name the Rust harness printed ("Mixed").
func (p profile) String() string {
	n := profileNames[p]
	return strings.ToUpper(n[:1]) + n[1:]
}

func (p *profile) Set(s string) error {
	for i, n := range profileNames {
		if s == n {
			*p = profile(i)
			return nil
		}
	}
	return fmt.Errorf("invalid value %q [possible values: %s]", s, strings.Join(profileNames[:], ", "))
}

// uintList is a comma-separated, repeatable list flag whose first Set
// replaces the default.
type uintList struct {
	vals []uint
	set  bool
}

func (l *uintList) String() string {
	parts := make([]string, len(l.vals))
	for i, v := range l.vals {
		parts[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(parts, ",")
}

func (l *uintList) Set(s string) error {
	if !l.set {
		l.vals, l.set = nil, true
	}
	for part := range strings.SplitSeq(s, ",") {
		v, err := strconv.ParseUint(part, 10, strconv.IntSize)
		if err != nil {
			return fmt.Errorf("invalid value %q: %w", part, err)
		}
		l.vals = append(l.vals, uint(v))
	}
	return nil
}

// envOr is the env var's value, or def when it is unset or empty.
func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type targetOpts struct {
	base        string
	token       string
	timeoutSecs uint64
	// containerID is "" when not given: auto-discovered from
	// /api/containers/current.
	containerID string
}

func (t *targetOpts) register(fs *flag.FlagSet) {
	fs.StringVar(&t.base, "base", envOr("SENTINEL_BENCH_BASE", "http://127.0.0.1:18889"), "Base URL, e.g. http://127.0.0.1:18889 (env SENTINEL_BENCH_BASE)")
	fs.StringVar(&t.token, "token", envOr("SENTINEL_BENCH_TOKEN", defaultToken), "Bearer token, must match the server TOKEN (env SENTINEL_BENCH_TOKEN)")
	fs.Uint64Var(&t.timeoutSecs, "timeout-secs", 5, "Request timeout seconds")
	fs.StringVar(&t.containerID, "container-id", os.Getenv("SENTINEL_BENCH_CONTAINER_ID"), "Container id for the per-container endpoint benchmarks; auto-discovered from /api/containers/current when omitted (env SENTINEL_BENCH_CONTAINER_ID)")
}

type loadOpts struct {
	target      targetOpts
	duration    uint64
	warmup      uint
	concurrency []uint
}

type stressOpts struct {
	target          targetOpts
	concurrency     uint
	duration        uint64
	warmup          uint
	profile         profile
	maxErrorPct     float64
	maxP99Ms        float64
	healthEverySecs uint64
}

func defaultGeoipDir() string {
	return filepath.Join(os.TempDir(), "sentinel-bench-geoip")
}

// errUsage reports a command-line error; it exits 2 like clap.
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	noSysinfo := false
	rest := args[:0:0]
	for _, a := range args {
		if a == "--no-sysinfo" || a == "-no-sysinfo" {
			noSysinfo = true
			continue
		}
		rest = append(rest, a)
	}
	if len(rest) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, cmdArgs := rest[0], rest[1:]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "-V", "--version":
		fmt.Fprintf(stdout, "sentinel-bench %s\n", version.Package)
		return 0
	}

	runCmd, err := parseCommand(cmd, cmdArgs, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		if !errors.Is(err, errUsage) {
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return 2
	}

	// Every results capture includes the host configuration (BENCHMARK.md):
	// `sys` prints it alone, other commands print it once as a header.
	if cmd == "sys" {
		printSystemConfig(stdout)
		return 0
	}
	if !noSysinfo {
		printSystemConfig(stdout)
		fmt.Fprintln(stdout)
	}

	stressPass, err := runCmd(stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	if !stressPass {
		return 2
	}
	return 0
}

// command runs one parsed subcommand; it reports false when a stress phase
// failed its thresholds.
type command func(stdout, stderr io.Writer) (bool, error)

func parseCommand(name string, args []string, stderr io.Writer) (command, error) {
	fs := flag.NewFlagSet("sentinel-bench "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cmd command

	switch name {
	case "sys":
		cmd = func(io.Writer, io.Writer) (bool, error) { return true, nil }

	case "latency":
		var t targetOpts
		t.register(fs)
		cmd = func(stdout, stderr io.Writer) (bool, error) {
			return true, runLatency(stdout, &t, resolveEndpoints(stderr, &t))
		}

	case "load":
		o := loadOpts{}
		o.target.register(fs)
		conc := uintList{vals: []uint{1, 10, 32}}
		fs.Uint64Var(&o.duration, "duration", 8, "Duration of each concurrency cell (seconds)")
		fs.UintVar(&o.warmup, "warmup", 20, "Warm-up requests per URL before timing")
		fs.Var(&conc, "concurrency", "Comma-separated concurrency levels")
		cmd = func(stdout, stderr io.Writer) (bool, error) {
			o.concurrency = conc.vals
			return true, runLoad(stdout, &o, resolveEndpoints(stderr, &o.target))
		}

	case "stress":
		o := stressOpts{}
		o.target.register(fs)
		fs.UintVar(&o.concurrency, "concurrency", 256, "Peak concurrent in-flight requests")
		fs.Uint64Var(&o.duration, "duration", 30, "Total stress duration (seconds)")
		fs.UintVar(&o.warmup, "warmup", 50, "Warm-up requests on /api/health before starting")
		fs.Var(&o.profile, "profile", "Load shape: mixed, ramp, burst, soak (default mixed)")
		fs.Float64Var(&o.maxErrorPct, "max-error-pct", 1.0, "Fail if the error rate (non-200 or transport) exceeds this percent")
		fs.Float64Var(&o.maxP99Ms, "max-p99-ms", 0, "Fail if p99 latency exceeds this many milliseconds (0 = disabled)")
		fs.Uint64Var(&o.healthEverySecs, "health-every-secs", 2, "Interval for mid-stress health probes (seconds; 0 = disabled)")
		cmd = func(stdout, stderr io.Writer) (bool, error) {
			return runStress(stdout, stderr, &o, resolveEndpoints(stderr, &o.target))
		}

	case "storage":
		o := storageOpts{}
		fs.StringVar(&o.treeDir, "tree-dir", "/tmp", "Directory to build the synthetic tree under (a unique subdir is created)")
		fs.UintVar(&o.breadth, "breadth", 4, "Child directories per directory level")
		fs.UintVar(&o.depth, "depth", 4, "Nesting depth of the synthetic tree")
		fs.UintVar(&o.filesPerDir, "files-per-dir", 8, "Regular files per directory")
		fs.UintVar(&o.fileBytes, "file-bytes", 4096, "Bytes per synthetic file")
		fs.BoolVar(&o.keep, "keep", false, "Keep the synthetic tree after the run instead of deleting it")
		fs.UintVar(&o.rows, "rows", 100_000, "Total rows for the store write / downsample phases")
		fs.BoolVar(&o.stress, "stress", false, "Use larger, worst-case parameters (deep+wide tree, more rows)")
		cmd = func(stdout, _ io.Writer) (bool, error) { return true, runStorage(stdout, o) }

	case "analytics":
		o := defaultAnalyticsOpts(targetOpts{})
		o.target.register(fs)
		cfPct := uint(o.cfHeaderPct)
		fs.UintVar(&o.events, "events", o.events, "Synthetic requests processed in the parse/enrich/aggregate phase")
		fs.UintVar(&o.apps, "apps", o.apps, "Distinct application UUIDs in the generated workload")
		fs.UintVar(&o.paths, "paths", o.paths, "Distinct request paths in the generated workload")
		fs.UintVar(&o.minutes, "minutes", o.minutes, "Minute buckets seeded before compaction (minimum effective value: 60)")
		fs.UintVar(&o.topn, "topn", o.topn, "Top-N aggregation cap")
		fs.UintVar(&o.queryIterations, "query-iterations", o.queryIterations, "Repetitions for each store and HTTP query")
		fs.StringVar(&o.accessLog, "access-log", "", "Live Sentinel access log; omit to skip the end-to-end phase")
		fs.Uint64Var(&o.stressDuration, "stress-duration", o.stressDuration, "Concurrent live analytics stress duration; 0 disables phase F")
		fs.Var(&o.stressProfile, "stress-profile", "Live analytics load shape: mixed, ramp, burst, soak (default mixed)")
		fs.UintVar(&o.stressConcurrency, "stress-concurrency", o.stressConcurrency, "Concurrent analytics query workers in phase F")
		fs.UintVar(&o.stressLogRate, "stress-log-rate", o.stressLogRate, "Target synthetic access-log records appended per second in phase F")
		fs.Float64Var(&o.maxErrorPct, "max-error-pct", o.maxErrorPct, "Fail phase F above this query error percentage")
		fs.Float64Var(&o.maxP99Ms, "max-p99-ms", o.maxP99Ms, "Fail phase F above this p99 in milliseconds; 0 disables the ceiling")
		fs.UintVar(&cfPct, "cf-header-pct", cfPct, "Percent of synthetic lines with Cloudflare Cf-Ipcountry (rest use GeoIP)")
		fs.BoolVar(&o.noGeoip, "no-geoip", false, "Skip GeoIP download/lookup; only CF-header lines get a country")
		fs.BoolVar(&o.requireGeoip, "require-geoip", false, "Fail if GeoIP cannot load in-process or live attribution stays null")
		fs.StringVar(&o.geoipDir, "geoip-dir", o.geoipDir, "Cache directory for the in-process GeoIP database download")
		fs.StringVar(&o.geoipDbURL, "geoip-db-url", o.geoipDbURL, "Override GeoIP database URL (env GEOIP_DB_URL)")
		fs.StringVar(&o.geoipMaxmindKey, "geoip-maxmind-key", o.geoipMaxmindKey, "MaxMind license key (env GEOIP_MAXMIND_LICENSE_KEY)")
		fs.StringVar(&o.geoipMaxmindEdition, "geoip-maxmind-edition", o.geoipMaxmindEdition, "MaxMind edition when a license key is set (env GEOIP_MAXMIND_EDITION)")
		cmd = func(stdout, _ io.Writer) (bool, error) {
			if cfPct > 255 {
				return false, fmt.Errorf("--cf-header-pct %d out of range 0-255", cfPct)
			}
			o.cfHeaderPct = uint8(cfPct)
			return true, runAnalytics(stdout, &o)
		}

	case "suite":
		var t targetOpts
		t.register(fs)
		stressProfile := profileMixed
		var stressConcurrency uint
		var stressDuration uint64
		var analytics bool
		var accessLog string
		fs.Var(&stressProfile, "stress-profile", "Stress profile used by the suite's stress phase (default mixed)")
		fs.UintVar(&stressConcurrency, "stress-concurrency", 256, "Peak concurrency for the suite stress phase")
		fs.Uint64Var(&stressDuration, "stress-duration", 30, "Duration (seconds) for the suite stress phase")
		fs.BoolVar(&analytics, "analytics", false, "Include the traffic-analytics pipeline benchmark")
		fs.StringVar(&accessLog, "analytics-access-log", "", "Live Sentinel access log; enables the analytics end-to-end phase")
		cmd = func(stdout, stderr io.Writer) (bool, error) {
			endpoints := resolveEndpoints(stderr, &t)
			if err := runLatency(stdout, &t, endpoints); err != nil {
				return false, err
			}
			fmt.Fprintln(stdout)
			load := loadOpts{target: t, duration: 8, warmup: 20, concurrency: []uint{1, 10, 32}}
			if err := runLoad(stdout, &load, endpoints); err != nil {
				return false, err
			}
			fmt.Fprintln(stdout)
			pass, err := runStress(stdout, stderr, &stressOpts{
				target:          t,
				concurrency:     stressConcurrency,
				duration:        stressDuration,
				warmup:          50,
				profile:         stressProfile,
				maxErrorPct:     1.0,
				healthEverySecs: 2,
			}, endpoints)
			if err != nil {
				return false, err
			}
			if analytics {
				fmt.Fprintln(stdout)
				o := defaultAnalyticsOpts(t)
				o.accessLog = accessLog
				if err := runAnalytics(stdout, &o); err != nil {
					return pass, err
				}
			}
			return pass, nil
		}

	default:
		fmt.Fprintf(stderr, "error: unrecognized subcommand '%s'\n\n%s", name, usage)
		return nil, errUsage
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, errUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument '%s'\n", fs.Arg(0))
		return nil, errUsage
	}
	return cmd, nil
}
