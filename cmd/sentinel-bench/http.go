package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type endpoint struct {
	path string
	// weight is the relative share of mixed stress traffic.
	weight uint32
	// latencyN is the sequential latency sample count (0 = skip in latency mode).
	latencyN uint32
	// inLoad includes the path in the concurrent throughput grid.
	inLoad bool
}

// baseEndpoints are the parameter-free endpoints, benchmarked on every run.
// /api/summary and /api/containers/current are the bulk fleet-dashboard reads
// (one request each replacing many per-series / per-container round-trips),
// so they carry real stress weight and sit in the load grid.
func baseEndpoints() []endpoint {
	return []endpoint{
		{"/api/health", 4, 80, true},
		{"/api/version", 1, 80, false},
		{"/api/cpu/current", 3, 80, true},
		{"/api/memory/current", 3, 80, true},
		{"/api/cpu/history", 2, 40, true},
		{"/api/memory/history", 2, 40, false},
		{"/api/disk/current", 3, 80, true},
		{"/api/disk/history", 2, 40, false},
		{"/api/network/current", 3, 80, true},
		{"/api/network/history", 2, 40, false},
		{"/api/load/current", 2, 80, false},
		{"/api/load/history", 1, 40, false},
		// Coolify-shaped long-range reads: Sentinel averages rows per window.
		{"/api/cpu/history?bucket_ms=600000", 1, 40, false},
		{"/api/memory/history?bucket_ms=600000", 1, 40, false},
		{"/api/disk/history?bucket_ms=600000", 1, 40, false},
		{"/api/summary", 3, 80, true},
		{"/api/containers/current", 3, 80, true},
	}
}

// containerEndpoints are appended only when a container id resolves. They
// join the latency and stress mixes; the load grid stays on the id-free set.
func containerEndpoints(id string) []endpoint {
	p := "/api/container/" + id
	return []endpoint{
		{p + "/cpu/history", 1, 40, false},
		{p + "/memory/history", 1, 40, false},
		{p + "/disk/current", 1, 60, false},
		{p + "/disk/history", 1, 40, false},
		{p + "/network/history", 1, 40, false},
		{p + "/memory/history?bucket_ms=600000", 1, 40, false},
	}
}

// resolveContainerID is the explicit id, else the first row id of
// /api/containers/current; false when neither is available.
func resolveContainerID(client *http.Client, base, token, provided string) (string, bool) {
	if provided != "" {
		return provided, true
	}
	resp, err := get(client, base+"/api/containers/current", token)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", false
	}
	var rows []map[string]any
	if json.NewDecoder(resp.Body).Decode(&rows) != nil {
		return "", false
	}
	for _, row := range rows {
		if id, ok := row["id"].(string); ok {
			return id, true
		}
	}
	return "", false
}

// resolveEndpoints is the id-free base plus, when a container id resolves,
// the per-container endpoints.
func resolveEndpoints(stderr io.Writer, t *targetOpts) []endpoint {
	endpoints := baseEndpoints()
	client := newClient(t.timeoutSecs)
	if id, ok := resolveContainerID(client, normalizeBase(t.base), t.token, t.containerID); ok {
		fmt.Fprintf(stderr, "per-container endpoints target container id: %s\n", id)
		return append(endpoints, containerEndpoints(id)...)
	}
	fmt.Fprintln(stderr, "no container id available (none provided, none from /api/containers/current); "+
		"skipping per-container endpoint benchmarks")
	return endpoints
}

type stats struct {
	ok   atomic.Uint64
	fail atomic.Uint64

	mu sync.Mutex
	// samples are latencies in microseconds, capped to bound memory under stress.
	samples   []uint64
	sampleCap int
}

func newStats(sampleCap int) *stats {
	return &stats{samples: make([]uint64, 0, min(sampleCap, 1_000_000)), sampleCap: sampleCap}
}

func (s *stats) recordOK(micros uint64) {
	s.ok.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.samples) < s.sampleCap {
		s.samples = append(s.samples, micros)
		return
	}
	// Reservoir-style overwrite of a random-ish slot using micros as entropy.
	s.samples[micros*2654435761%uint64(s.sampleCap)] = micros
}

func (s *stats) recordFail() { s.fail.Add(1) }

func (s *stats) snapshot() snapshot {
	ok, fail := s.ok.Load(), s.fail.Load()
	s.mu.Lock()
	samples := slices.Clone(s.samples)
	s.mu.Unlock()
	slices.Sort(samples)
	return snapshot{ok: ok, fail: fail, samples: samples}
}

// record files one request result: a 200 records its latency, anything else
// (another status or a transport error) is a failure.
func (s *stats) record(status int, d time.Duration, err error) {
	if err == nil && status == http.StatusOK {
		s.recordOK(uint64(d.Microseconds()))
	} else {
		s.recordFail()
	}
}

type snapshot struct {
	ok, fail uint64
	// samples are sorted ascending, in microseconds.
	samples []uint64
}

func (s snapshot) total() uint64 { return s.ok + s.fail }

func (s snapshot) errorPct() float64 {
	t := s.total()
	if t == 0 {
		return 0
	}
	return float64(s.fail) / float64(t) * 100
}

func (s snapshot) rps(durationSecs float64) float64 {
	if durationSecs <= 0 {
		return 0
	}
	return float64(s.ok) / durationSecs
}

func (s snapshot) pctMs(p float64) float64 {
	n := len(s.samples)
	if n == 0 {
		return math.NaN()
	}
	idx := min(int(math.Round(p/100*float64(n-1))), n-1)
	return float64(s.samples[idx]) / 1000
}

func (s snapshot) avgMs() float64 {
	if len(s.samples) == 0 {
		return math.NaN()
	}
	var sum uint64
	for _, v := range s.samples {
		sum += v
	}
	return float64(sum) / float64(len(s.samples)) / 1000
}

func (s snapshot) minMs() float64 {
	if len(s.samples) == 0 {
		return math.NaN()
	}
	return float64(s.samples[0]) / 1000
}

func (s snapshot) maxMs() float64 {
	if len(s.samples) == 0 {
		return math.NaN()
	}
	return float64(s.samples[len(s.samples)-1]) / 1000
}

func normalizeBase(base string) string { return strings.TrimRight(base, "/") }

func newClient(timeoutSecs uint64) *http.Client {
	return &http.Client{Timeout: time.Duration(timeoutSecs) * time.Second}
}

func get(client *http.Client, url, token string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return client.Do(req)
}

func printRow(w io.Writer, label string, c uint, durationSecs float64, s snapshot) {
	fmt.Fprintf(w, "%-32s c=%-3d t=%4.0fs  ok=%-8d fail=%-6d rps=%8.1f  "+
		"avg=%7.2fms  p50=%7.2fms  p95=%7.2fms  p99=%7.2fms  max=%7.2fms  err=%5.2f%%\n",
		label, c, durationSecs, s.ok, s.fail, s.rps(durationSecs),
		s.avgMs(), s.pctMs(50), s.pctMs(95), s.pctMs(99), s.maxMs(), s.errorPct())
}

func printLatencyRow(w io.Writer, label string, s snapshot) {
	fmt.Fprintf(w, "%-28s ok=%-4d fail=%-3d avg=%7.2fms  p50=%7.2fms  p95=%7.2fms  "+
		"p99=%7.2fms  min=%7.2fms  max=%7.2fms\n",
		label, s.ok, s.fail, s.avgMs(), s.pctMs(50), s.pctMs(95), s.pctMs(99), s.minMs(), s.maxMs())
}

func runLatency(w io.Writer, t *targetOpts, endpoints []endpoint) error {
	base := normalizeBase(t.base)
	tgt, err := parseTarget(base, t.token, t.timeoutSecs)
	if err != nil {
		return err
	}
	conn := tgt.conn()
	defer conn.close()
	fmt.Fprintln(w, "=== Sequential latency ===")
	fmt.Fprintf(w, "base=%s\n", base)
	for _, ep := range endpoints {
		if ep.latencyN == 0 {
			continue
		}
		s := newStats(int(ep.latencyN) * 2)
		for range ep.latencyN {
			s.record(conn.get(ep.path))
		}
		printLatencyRow(w, ep.path, s.snapshot())
	}
	return nil
}

// runLoadCell holds concurrency workers, each on its own connection, on one
// path until duration elapses.
func runLoadCell(tgt *target, path string, concurrency uint, duration time.Duration, sampleCap int) snapshot {
	s := newStats(sampleCap)
	deadline := time.Now().Add(duration)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Go(func() {
			conn := tgt.conn()
			defer conn.close()
			for time.Now().Before(deadline) {
				s.record(conn.get(path))
			}
		})
	}
	wg.Wait()
	return s.snapshot()
}

func runLoad(w io.Writer, o *loadOpts, endpoints []endpoint) error {
	base := normalizeBase(o.target.base)
	tgt, err := parseTarget(base, o.target.token, o.target.timeoutSecs)
	if err != nil {
		return err
	}
	warm := tgt.conn()
	defer warm.close()
	duration := time.Duration(o.duration) * time.Second
	conc := o.concurrency
	if len(conc) == 0 {
		conc = []uint{1, 10, 32}
	}
	concStr := make([]string, len(conc))
	for i, c := range conc {
		concStr[i] = strconv.FormatUint(uint64(c), 10)
	}

	fmt.Fprintln(w, "=== Concurrent load (throughput grid) ===")
	fmt.Fprintf(w, "base=%s duration=%ds concurrencies=[%s] warmup=%d\n",
		base, o.duration, strings.Join(concStr, ", "), o.warmup)

	for _, ep := range endpoints {
		if !ep.inLoad {
			continue
		}
		warm.warmup(ep.path, o.warmup)
		for _, c := range conc {
			if c == 0 {
				continue
			}
			snap := runLoadCell(tgt, ep.path, c, duration, 200_000)
			printRow(w, ep.path, c, float64(o.duration), snap)
		}
	}
	return nil
}

func pickEndpoint(tick uint64, endpoints []endpoint) *endpoint {
	var total uint32
	for _, e := range endpoints {
		total += e.weight
	}
	if total == 0 {
		return &endpoints[0]
	}
	r := uint32(tick * 0x9E3779B9 % uint64(total))
	for i := range endpoints {
		if r < endpoints[i].weight {
			return &endpoints[i]
		}
		r -= endpoints[i].weight
	}
	return &endpoints[0]
}

// stressTargetConcurrency is the effective concurrency at elapsed.
func stressTargetConcurrency(p profile, peak uint, elapsed, total time.Duration) uint {
	peak = max(peak, 1)
	switch p {
	case profileRamp:
		if total == 0 {
			return peak
		}
		frac := min(max(elapsed.Seconds()/total.Seconds(), 0), 1)
		return uint(max(math.Ceil(float64(peak)*frac), 1))
	case profileBurst:
		// 2s on, 2s off.
		if uint64(elapsed/time.Second)%4 < 2 {
			return peak
		}
		return 1
	case profileMixed, profileSoak:
		return peak
	}
	return peak
}

func runStress(w, stderr io.Writer, o *stressOpts, endpoints []endpoint) (bool, error) {
	base := normalizeBase(o.target.base)
	tgt, err := parseTarget(base, o.target.token, o.target.timeoutSecs)
	if err != nil {
		return false, err
	}
	peak := max(o.concurrency, 1)
	total := time.Duration(max(o.duration, 1)) * time.Second
	s := newStats(500_000)
	var stop atomic.Bool
	inFlight := make(chan struct{}, peak)
	var healthFails atomic.Uint64

	p99Limit := "off"
	if o.maxP99Ms > 0 {
		p99Limit = fmt.Sprintf("%.1f", o.maxP99Ms)
	}
	fmt.Fprintln(w, "=== Stress ===")
	fmt.Fprintf(w, "base=%s profile=%v peak_concurrency=%d duration=%ds max_error_pct=%s%% max_p99_ms=%s\n",
		base, o.profile, peak, o.duration, strconv.FormatFloat(o.maxErrorPct, 'f', -1, 64), p99Limit)

	const healthPath = "/api/health"
	healthConn := tgt.conn()
	defer healthConn.close()
	healthConn.warmup(healthPath, o.warmup)

	start := time.Now()
	deadline := start.Add(total)

	var health sync.WaitGroup
	if o.healthEverySecs > 0 {
		every := time.Duration(o.healthEverySecs) * time.Second
		health.Go(func() {
			conn := tgt.conn()
			defer conn.close()
			for !stop.Load() {
				time.Sleep(every)
				if stop.Load() {
					return
				}
				if status, _, err := conn.get(healthPath); err != nil || status != http.StatusOK {
					healthFails.Add(1)
				}
			}
		})
	}

	// Always peak workers; each sends only while in-flight is under the
	// profile's target concurrency.
	var active, tick atomic.Uint64
	var workers sync.WaitGroup
	for range peak {
		workers.Go(func() {
			conn := tgt.conn()
			defer conn.close()
			for !stop.Load() && time.Now().Before(deadline) {
				target := stressTargetConcurrency(o.profile, peak, time.Since(start), total)
				if active.Load() >= uint64(target) {
					runtime.Gosched()
					continue
				}
				select {
				case inFlight <- struct{}{}:
				default:
					runtime.Gosched()
					continue
				}
				active.Add(1)
				ep := pickEndpoint(tick.Add(1)-1, endpoints)
				s.record(conn.get(ep.path))
				active.Add(^uint64(0))
				<-inFlight
			}
		})
	}

	// Progress every 5s.
	for time.Now().Before(deadline) {
		time.Sleep(min(time.Until(deadline), 5*time.Second))
		if !time.Now().Before(deadline) {
			break
		}
		partial := s.snapshot()
		elapsed := time.Since(start).Seconds()
		fmt.Fprintf(stderr, "  … stress %5.1fs  ok=%d fail=%d rps=%.0f err=%.2f%% p99=%.1fms\n",
			elapsed, partial.ok, partial.fail, partial.rps(elapsed), partial.errorPct(), partial.pctMs(99))
	}

	stop.Store(true)
	workers.Wait()
	health.Wait()

	elapsed := time.Since(start).Seconds()
	snap := s.snapshot()
	hf := healthFails.Load()

	fmt.Fprintln(w, "--- stress summary ---")
	printRow(w, "mixed(all endpoints)", peak, elapsed, snap)
	fmt.Fprintf(w, "health_probe_failures=%d  sample_count=%d  total_requests=%d\n", hf, len(snap.samples), snap.total())

	// Post-stress health must still work.
	postOK := false
	switch status, d, err := healthConn.get(healthPath); {
	case err != nil:
		fmt.Fprintf(w, "post_stress_health=FAIL error=%v\n", err)
	case status != http.StatusOK:
		fmt.Fprintf(w, "post_stress_health=FAIL status=%d\n", status)
	default:
		fmt.Fprintf(w, "post_stress_health=ok latency_ms=%.2f\n", d.Seconds()*1000)
		postOK = true
	}

	pass := true
	if snap.errorPct() > o.maxErrorPct {
		fmt.Fprintf(w, "FAIL: error rate %.2f%% > max_error_pct %.2f%%\n", snap.errorPct(), o.maxErrorPct)
		pass = false
	}
	if o.maxP99Ms > 0 && snap.pctMs(99) > o.maxP99Ms {
		fmt.Fprintf(w, "FAIL: p99 %.2fms > max_p99_ms %.2fms\n", snap.pctMs(99), o.maxP99Ms)
		pass = false
	}
	if hf > 0 {
		fmt.Fprintf(w, "FAIL: mid-stress health probes failed (%d)\n", hf)
		pass = false
	}
	if !postOK {
		fmt.Fprintln(w, "FAIL: post-stress /api/health not OK")
		pass = false
	}
	if pass {
		fmt.Fprintln(w, "stress_result=PASS")
	} else {
		fmt.Fprintln(w, "stress_result=FAIL")
	}
	return pass, nil
}
