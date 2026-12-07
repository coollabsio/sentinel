package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/coollabsio/sentinel/internal/api"
	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/version"
)

// runMainEnv makes the test binary run main instead of the tests, so the
// process tests exercise the real binary entry point.
const runMainEnv = "SENTINEL_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		os.Unsetenv(runMainEnv)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// sentinelCommand runs the binary in dir with an empty environment.
func sentinelCommand(dir string, args []string, env ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = dir
	cmd.Env = append([]string{runMainEnv + "=1"}, env...)
	return cmd
}

func output(t *testing.T, cmd *exec.Cmd) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

func controlTLSConfig() *config.ControlTLSConfig {
	return &config.ControlTLSConfig{CaPath: "/etc/coolify/sentinel-flux-ca.pem", TrustBundleVersion: 1}
}

func commandJournal(t *testing.T) *store.CommandJournal {
	journal, err := store.OpenCommandJournalInMemory(7, 100_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	return journal
}

func TestAServiceExitIsStillUnexpectedBeforeShutdown(t *testing.T) {
	t.Run("a_clean_service_exit_is_still_unexpected_before_shutdown", func(t *testing.T) {
		err := unexpectedServiceExit(serviceExit{})
		if err == nil || !strings.Contains(err.Error(), "stopped unexpectedly") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a_service_error_is_propagated", func(t *testing.T) {
		err := unexpectedServiceExit(serviceExit{err: errors.New("api failed")})
		if err == nil || err.Error() != "api failed" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("control and panic exits", func(t *testing.T) {
		for _, c := range []struct {
			exit serviceExit
			want string
		}{
			{serviceExit{control: true}, "Sentinel control task stopped unexpectedly"},
			{serviceExit{control: true, panicked: "boom"}, `Sentinel control task failed: task panicked with message "boom"`},
			{serviceExit{panicked: errors.New("nil map")}, `required service task failed: task panicked with message "nil map"`},
		} {
			if got := unexpectedServiceExit(c.exit).Error(); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		}
	})
}

func TestServicesReportTheFirstExitAndRecoverPanics(t *testing.T) {
	tasks := newServices()
	block := make(chan struct{})
	tasks.spawn(false, func() error { <-block; return nil })
	tasks.spawn(false, func() error { panic("boom") })
	exit := <-tasks.exits
	if exit.panicked != "boom" {
		t.Fatalf("got %+v", exit)
	}
	close(block)
	select {
	case <-tasks.stopped():
	case <-time.After(time.Second):
		t.Fatal("services did not stop")
	}
}

func TestControlAssignmentStaysDormantWhenDisabled(t *testing.T) {
	if assignmentClient(false, "", "", "", nil, nil, commandJournal(t)) != nil {
		t.Fatal("client created while disabled")
	}
}

func TestControlAssignmentClientIsCreatedWhenEnabled(t *testing.T) {
	if assignmentClient(true, "https://coolify.example.com", "token", "main", controlTLSConfig(), nil, commandJournal(t)) == nil {
		t.Fatal("client not created")
	}
}

func TestInvalidControlAssignmentConfigurationDoesNotFailStartup(t *testing.T) {
	if assignmentClient(true, "not-a-url", "token", "main", controlTLSConfig(), nil, commandJournal(t)) != nil {
		t.Fatal("client created for an invalid endpoint")
	}
	if assignmentClient(true, "https://coolify.example.com", "token", "main", nil, nil, commandJournal(t)) != nil {
		t.Fatal("client created without TLS configuration")
	}
	if assignmentClient(true, "", "token", "main", controlTLSConfig(), nil, commandJournal(t)) != nil {
		t.Fatal("client created without an endpoint")
	}
}

func TestParsesThePrivateDiscoveryDnsProcessMode(t *testing.T) {
	parsed, exit := parseCLI([]string{"discovery-dns", "--bind", "10.240.0.2:53", "--zone", "coolify.internal", "--corrosion-config", "/etc/corrosion/config.toml"})
	if exit != nil {
		t.Fatalf("exit %+v", exit)
	}
	if parsed.discoveryDNS == nil || parsed.discoveryDNS.bind.String() != "10.240.0.2:53" {
		t.Fatalf("got %+v", parsed.discoveryDNS)
	}
	parsed, exit = parseCLI([]string{"discovery-dns", "--bind=10.240.0.2:53"})
	if exit != nil || parsed.discoveryDNS.zone != "coolify.internal" || parsed.discoveryDNS.corrosionConfig != "/etc/corrosion/config.toml" {
		t.Fatalf("defaults: %+v %+v", parsed.discoveryDNS, exit)
	}
}

// enabledDebugTargets logs one record per target through the filter that
// main installs and returns the targets that passed.
func enabledDebugTargets(debug bool) []string {
	filter, _ := parseLogFilter(defaultLogFilter(debug))
	seen := &recorder{}
	logger := slog.New(&filterHandler{filter: filter, next: seen})
	logger.Debug("own", "target", "sentinel")
	logger.Debug("own", "target", "push")
	logger.Debug("own", "target", "collector::storage")
	logger.Debug("--requirepass secret", "target", "bollard::docker")
	logger.Debug("dependency", "target", "hyper_util::client")
	logger.Debug("dependency", "target", "reqwest::connect")
	logger.Info("dependency info", "target", "bollard::docker")
	return seen.targets
}

type recorder struct{ targets []string }

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) Handle(_ context.Context, record slog.Record) error {
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "target" {
			r.targets = append(r.targets, attr.Value.String())
		}
		return true
	})
	return nil
}
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recorder) WithGroup(string) slog.Handler      { return r }

func TestDebugModeEnablesDebugLogsOnlyForSentinelCrates(t *testing.T) {
	got := enabledDebugTargets(true)
	want := []string{"sentinel", "push", "collector::storage", "bollard::docker"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestInfoModeDropsAllDebugLogs(t *testing.T) {
	if got := enabledDebugTargets(false); !slices.Equal(got, []string{"bollard::docker"}) {
		t.Fatalf("got %v", got)
	}
}

func TestLogTargetsAreTheCallerPackages(t *testing.T) {
	filter, _ := parseLogFilter(defaultLogFilter(true))
	var out bytes.Buffer
	logger := slog.New(&filterHandler{filter: filter, next: slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})})
	logger.Debug("from main")
	if !strings.Contains(out.String(), "from main") {
		t.Fatalf("package main debug log dropped: %q", out.String())
	}
	if got := component(0); got != "" {
		t.Fatalf("component(0) = %q", got)
	}
	for spec, want := range map[string]bool{"": false, "off": false, "sentinel=debug": true, "warn,sentinel=trace": true, "bogus=loud": false} {
		filter, ok := parseLogFilter(spec)
		if spec == "bogus=loud" {
			if ok {
				t.Errorf("%q parsed", spec)
			}
			continue
		}
		if got := filter.enabled("sentinel", slog.LevelDebug); got != want {
			t.Errorf("%q: enabled = %v, want %v", spec, got, want)
		}
	}
}

// TestFrozenWireTypes asserts the JSON types the API emits, independently
// of the handlers: the last line of defence for the frozen wire format.
func TestFrozenWireTypes(t *testing.T) {
	st, err := store.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	must(t, st.InsertCPU(1_700_000_000_000, 42.5))
	must(t, st.InsertMemory(store.MemRow{Time: 1_700_000_000_000, Total: 100, Available: 40, Used: 60, UsedPercent: 60, Free: 40}))
	must(t, st.InsertContainerBatch(1_700_000_000_000, []store.ContainerSample{{
		ContainerID: "web", CPUPercent: 1, MemTotal: 10, MemAvailable: 4, MemUsed: 6, MemUsedPercent: 60, MemFree: 4,
	}}))
	cfg := config.LoadForTest()
	cfg.Token = "secret"
	dockerClient, err := docker.New()
	if err != nil {
		t.Fatal(err)
	}
	sampler := api.NewSampler(collector.NewHostSampler())
	handler := api.Router(&api.State{
		Config: cfg, Store: st, Sampler: sampler,
		Memory:           api.NewCachedMemory(collector.NewHostSampler().SampleMemory()),
		GeoIPAttribution: &api.Attribution{}, PushStatus: &push.SharedStatus{},
		Payload: push.NewPayloadBuilder(dockerClient, st, api.HostSummaryJSON),
	})
	fetch := func(uri string) any {
		req := httptest.NewRequest(http.MethodGet, uri, nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var value any
		if err := json.Unmarshal(rec.Body.Bytes(), &value); err != nil {
			t.Fatalf("%s: %v: %s", uri, err, rec.Body.String())
		}
		return value
	}
	first := func(uri string) map[string]any { return fetch(uri).([]any)[0].(map[string]any) }
	isString := func(v any) bool { _, ok := v.(string); return ok }
	isNumber := func(v any) bool { _, ok := v.(float64); return ok }

	row := first("/api/cpu/history")
	if !isString(row["time"]) || !isString(row["percent"]) {
		t.Errorf("cpu history: %v", row)
	}
	current := fetch("/api/cpu/current").(map[string]any)
	if !isString(current["time"]) || !isNumber(current["percent"]) {
		t.Errorf("cpu current: %v", current)
	}
	for _, uri := range []string{"/api/memory/history", "/api/container/web/memory/history"} {
		row := first(uri)
		if !isString(row["time"]) {
			t.Errorf("%s: time", uri)
		}
		for _, key := range []string{"total", "used", "free", "available", "usedPercent"} {
			if !isNumber(row[key]) {
				t.Errorf("%s: %s is not a number", uri, key)
			}
		}
		if _, ok := row["used_percent"]; ok {
			t.Errorf("%s: snake_case key", uri)
		}
	}
	row = first("/api/container/web/cpu/history")
	if !isString(row["percent"]) {
		t.Errorf("container cpu percent: %v", row)
	}
	if _, ok := row["container_id"]; ok {
		t.Errorf("container cpu history has container_id")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestHelpDoesNotRequireRuntimeConfiguration(t *testing.T) {
	stdout, stderr, code := output(t, sentinelCommand(t.TempDir(), []string{"--help"}))
	if code != 0 || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "--version") || stderr != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestVersionDoesNotRequireRuntimeConfiguration(t *testing.T) {
	stdout, stderr, code := output(t, sentinelCommand(t.TempDir(), []string{"--version"}))
	if code != 0 || strings.TrimSpace(stdout) != "sentinel "+version.String() || stderr != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestUnknownArgumentsAreRejectedBeforeStartup(t *testing.T) {
	_, stderr, code := output(t, sentinelCommand(t.TempDir(), []string{"--verison"}))
	if code != 2 || !strings.Contains(stderr, "unexpected argument") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}

func TestExitsNonzeroWithoutToken(t *testing.T) {
	_, stderr, code := output(t, sentinelCommand(t.TempDir(), nil, "PUSH_ENDPOINT=https://example.com"))
	if code == 0 || !strings.Contains(stderr, "TOKEN") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}

func TestExitsNonzeroWithoutPushEndpoint(t *testing.T) {
	_, stderr, code := output(t, sentinelCommand(t.TempDir(), nil, "TOKEN=t", "SENTINEL_DEVELOPMENT=0"))
	if code == 0 || !strings.Contains(stderr, "PUSH_ENDPOINT") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}

// A bind failure must fail the whole process non-zero, not leave the
// other services running.
func TestExitsNonzeroWhenPortAlreadyInUse(t *testing.T) {
	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	port := holder.Addr().(*net.TCPAddr).Port
	cmd := sentinelCommand(t.TempDir(), nil, "TOKEN=t", "PUSH_ENDPOINT=https://example.com", "SENTINEL_DEVELOPMENT=1", "PORT="+strconv.Itoa(port))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Fatal("binary did not exit after the expected bind failure")
	}
	if cmd.ProcessState.Success() {
		t.Fatal("binary must exit non-zero on a bind failure")
	}
	if !strings.Contains(stderr.String(), "Address already in use") {
		t.Fatalf("expected bind failure, stderr was: %s", stderr.String())
	}
}

// A legacy schema migration can take minutes on a large history, and
// Coolify restarts a Sentinel whose health check fails, which rolls the
// migration back. /api/health must answer while the migration runs.
func TestHealthAnswersDuringLegacySchemaMigration(t *testing.T) {
	workdir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(workdir, "db"), 0o755))
	db, err := sql.Open("sqlite", filepath.Join(workdir, "db/metrics.sqlite"))
	must(t, err)
	_, err = db.Exec(`CREATE TABLE container_cpu_usage (
			time VARCHAR, container_id VARCHAR, percent VARCHAR,
			PRIMARY KEY (time, container_id));
		WITH RECURSIVE t(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM t WHERE i < 99999),
			c(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM c WHERE j < 19)
		INSERT INTO container_cpu_usage
			SELECT CAST(1700000000000 + i * 10000 AS TEXT), 'container-' || j, '12.50' FROM t, c;`)
	must(t, err)
	must(t, db.Close())

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
	probe.Close()
	cmd := sentinelCommand(workdir, nil, "TOKEN=t", "PUSH_ENDPOINT=https://example.com", "SENTINEL_DEVELOPMENT=1",
		"COLLECTOR_ENABLED=false", "PORT="+port, "RUST_LOG=info")
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	migrationStarted := false
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "legacy metrics schema detected") {
			migrationStarted = true
			break
		}
	}
	if !migrationStarted {
		t.Fatal("the legacy schema migration did not start")
	}
	go io.Copy(io.Discard, stdout)
	get := func(path string) string {
		conn, err := net.Dial("tcp", "127.0.0.1:"+port)
		must(t, err)
		defer conn.Close()
		_, err = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		must(t, err)
		response, err := io.ReadAll(conn)
		must(t, err)
		return string(response)
	}
	health, cpu := get("/api/health"), get("/api/cpu")
	if !strings.HasPrefix(health, "HTTP/1.1 200") || !strings.HasSuffix(health, "ok") {
		t.Errorf("health response was: %s", health)
	}
	// The full API answers 401 without a token, so 503 proves that the
	// migration was still running.
	if !strings.HasPrefix(cpu, "HTTP/1.1 503") {
		t.Errorf("cpu response was: %s", cpu)
	}
}
