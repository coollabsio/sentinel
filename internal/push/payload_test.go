package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/store"
)

func TestRootFilesystemUsageIsAPercentage(t *testing.T) {
	pct, err := RootUsedPercentage()
	if err != nil {
		t.Fatal(err)
	}
	if pct > 100 {
		t.Fatalf("got %d", pct)
	}
}

func TestSnapshotMetadataReportsCompleteness(t *testing.T) {
	complete, _ := marshalJSON(SnapshotMetadata(0))
	if string(complete) != `{"complete":true,"inspection_failures":0,"version":1}` {
		t.Fatal(string(complete))
	}
	partial, _ := marshalJSON(SnapshotMetadata(3))
	if string(partial) != `{"complete":false,"inspection_failures":3,"version":1}` {
		t.Fatal(string(partial))
	}
}

func TestContainerEntrySerializesExpectedKeys(t *testing.T) {
	c := Container{
		Time:         "2023-11-14T22:13:20Z",
		ID:           "abc",
		Image:        "nginx",
		Name:         "web",
		State:        "running",
		Labels:       map[string]string{"k": "v"},
		HealthStatus: "healthy",
		RestartCount: 4,
	}
	got, err := marshalJSON(c)
	if err != nil {
		t.Fatal(err)
	}
	// serde_json::to_value sorts the keys.
	want := `{"health_status":"healthy","id":"abc","image":"nginx","labels":{"k":"v"},"name":"web","restart_count":4,"state":"running","time":"2023-11-14T22:13:20Z"}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestPushRequestSendsSentinelVersionHeader(t *testing.T) {
	cfg := config.LoadForTest()
	request, err := NewRequest(context.Background(), "http://localhost:8000/api/v1/sentinel/push", cfg, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if got := request.Header.Get("X-Sentinel-Version"); got != cfg.Version {
		t.Fatalf("got %q", got)
	}
}

// fakeDocker serves a container list and inspects on a Unix socket and points
// DOCKER_HOST at it. An id missing from inspects answers 404.
func fakeDocker(t *testing.T, containers string, inspects map[string]string) *docker.Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "push")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	inspectPath := regexp.MustCompile(`^/containers/([^/]+)/json$`)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.47")
		path := regexp.MustCompile(`^/v[0-9.]+`).ReplaceAllString(r.URL.Path, "")
		switch {
		case path == "/_ping":
			w.Write([]byte("OK"))
		case path == "/containers/json":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(containers))
		case inspectPath.MatchString(path) && inspects[inspectPath.FindStringSubmatch(path)[1]] != "":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(inspects[inspectPath.FindStringSubmatch(path)[1]]))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"No such container"}`))
		}
	}))
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	t.Setenv("DOCKER_HOST", "unix://"+sock)
	client, err := docker.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

const (
	idA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

var testContainers = `[
 {"Id":"` + idA + `","Names":["//web"],"Image":"nginx","State":"running","Labels":{"z":"1","a":"<b>&amp;\u2028"}},
 {"Id":"` + idB + `","Names":[],"Image":"scratch","State":"created"},
 {"Id":"` + idC + `","Names":["/gone"],"Image":"alpine","State":"exited","Labels":{}}
]`

var testInspects = map[string]string{
	idA: `{"Id":"` + idA + `","RestartCount":3,"State":{"Status":"running","Health":{"Status":"healthy"}}}`,
	idB: `{"Id":"` + idB + `","RestartCount":0,"State":{"Status":"created"}}`,
}

// summaryInDeclarationOrder stands in for the api's /api/summary body: a
// struct whose fields are not in key order.
type summaryInDeclarationOrder struct {
	Zeta  float64JSON  `json:"zeta"`
	Alpha *float64JSON `json:"alpha"`
	Mid   string       `json:"mid"`
}

func seededBuilder(t *testing.T) *PayloadBuilder {
	t.Helper()
	client := fakeDocker(t, testContainers, testInspects)
	st, err := store.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now().UnixMilli()
	ok(t, st.InsertCPU(now-600_000, 12.5))
	ok(t, st.InsertCPU(now-300_000, 30))
	ok(t, st.InsertMemory(store.MemRow{Time: now - 600_000, Total: 100, Used: 40, UsedPercent: 40}))
	ok(t, st.InsertMemory(store.MemRow{Time: now - 300_000, Total: 100, Used: 50, UsedPercent: 50.333}))
	ok(t, st.InsertDiskBatch(now-60_000, []store.DiskSample{{Mount: "/", Total: 1000, Used: 250, Available: 750, UsedPercent: 25}}))
	ok(t, st.InsertContainerDiskBatch(now-60_000, []store.ContainerDiskSample{{ContainerID: "web", WritableLayer: 7, VolumesTotal: 9}}))
	return NewPayloadBuilder(client, st, func(store.HostSummaryRows) any {
		return summaryInDeclarationOrder{Zeta: 3, Mid: "<&>"}
	})
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The payload keeps serde_json's bytes: keys sorted at every level, no HTML
// escaping, U+2028 raw, whole f64 as `3.0`, empty arrays not null.
func TestPayloadBytesMatchSerdeJson(t *testing.T) {
	builder := seededBuilder(t)
	payload, err := builder.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	keys := []string{"container_storage", "containers", "filesystem_usage", "filesystem_usage_root", "host_usage", "snapshot", "summary"}
	position := 0
	for _, key := range keys {
		index := bytes.Index(payload, []byte(`"`+key+`":`))
		if index < position {
			t.Fatalf("key %s out of order in %s", key, payload)
		}
		position = index
	}
	if len(fields) != len(keys) {
		t.Fatalf("keys: %v", fields)
	}

	var containers []json.RawMessage
	ok(t, json.Unmarshal(fields["containers"], &containers))
	got := make([]string, 0, len(containers))
	for _, c := range containers {
		got = append(got, regexp.MustCompile(`"time":"[^"]+"`).ReplaceAllString(string(c), `"time":"T"`))
	}
	slices.Sort(got)
	want := []string{
		`{"health_status":"healthy","id":"` + idA + `","image":"nginx","labels":{"a":"<b>&amp;` + "\u2028" + `","z":"1"},"name":"web","restart_count":3,"state":"running","time":"T"}`,
		`{"health_status":"unknown","id":"` + idB + `","image":"scratch","labels":{},"name":"bbbbbbbbbbbb","restart_count":0,"state":"created","time":"T"}`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("containers\ngot  %q\nwant %q", got, want)
	}
	timeText := regexp.MustCompile(`"time":"([^"]+)"`).FindAllSubmatch(fields["containers"], -1)
	if len(timeText) != 2 || !bytes.Equal(timeText[0][1], timeText[1][1]) {
		t.Fatalf("one time per cycle: %s", fields["containers"])
	}
	if _, err := time.Parse(time.RFC3339Nano, string(timeText[0][1])); err != nil || !bytes.HasSuffix(timeText[0][1], []byte("Z")) {
		t.Fatalf("time %s: %v", timeText[0][1], err)
	}

	used, err := RootUsedPercentage()
	ok(t, err)
	cpuCount := "null"
	if n := procStatCPUCount(); n > 0 {
		cpuCount = strconv.Itoa(n)
	}
	expect := map[string]string{
		"container_storage":     `[{"id":"web","volumesTotal":9,"writableLayer":7}]`,
		"filesystem_usage":      `[{"available":750,"mount":"/","total":1000,"used":250,"usedPercent":25.0}]`,
		"filesystem_usage_root": `{"used_percentage":"` + strconv.FormatUint(used, 10) + `"}`,
		"host_usage":            `{"cpu":{"avg_percent":21.25,"max_percent":30.0,"samples":2},"cpu_count":` + cpuCount + `,"memory":{"avg_used_percent":45.17,"max_used_percent":50.333,"samples":2},"window_seconds":3600}`,
		"snapshot":              `{"complete":false,"inspection_failures":1,"version":1}`,
		"summary":               `{"alpha":null,"mid":"<&>","zeta":3.0}`,
	}
	for key, want := range expect {
		if got := string(fields[key]); got != want {
			t.Errorf("%s\ngot  %s\nwant %s", key, got, want)
		}
	}
}

func TestPayloadWithoutContainersOrRowsHasEmptyArraysAndNullUsage(t *testing.T) {
	client := fakeDocker(t, `[]`, nil)
	st, err := store.OpenInMemory()
	ok(t, err)
	t.Cleanup(func() { st.Close() })
	builder := NewPayloadBuilder(client, st, func(store.HostSummaryRows) any { return nil })
	payload, err := builder.Build(context.Background())
	ok(t, err)
	used, _ := RootUsedPercentage()
	cpuCount := "null"
	if n := procStatCPUCount(); n > 0 {
		cpuCount = strconv.Itoa(n)
	}
	want := `{"container_storage":[],"containers":[],"filesystem_usage":[],"filesystem_usage_root":{"used_percentage":"` +
		strconv.FormatUint(used, 10) + `"},"host_usage":{"cpu":null,"cpu_count":` + cpuCount +
		`,"memory":null,"window_seconds":3600},"snapshot":{"complete":true,"inspection_failures":0,"version":1},"summary":null}`
	if string(payload) != want {
		t.Fatalf("got  %s\nwant %s", payload, want)
	}
}

func TestDockerUnreachableFailsTheBuild(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent/docker.sock")
	client, err := docker.New()
	ok(t, err)
	st, err := store.OpenInMemory()
	ok(t, err)
	t.Cleanup(func() { st.Close() })
	_, err = NewPayloadBuilder(client, st, nil).Build(context.Background())
	var dockerErr *DockerError
	if !errors.As(err, &dockerErr) || !strings.HasPrefix(err.Error(), "docker: docker: ") {
		t.Fatalf("got %v", err)
	}
}

// The request on the wire: POST, the payload as body, the headers reqwest
// sends, no User-Agent or Accept-Encoding, HTTP/1.1.
func TestPushOnceSendsThePayloadAndReadsRetryAfter(t *testing.T) {
	builder := seededBuilder(t)
	var request *http.Request
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request = r
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(http.StatusGone)
		w.Write([]byte("  {\"message\":\"Server not found\"}\n"))
	}))
	t.Cleanup(server.Close)
	cfg := config.LoadForTest()
	url := server.URL + "/api/v1/sentinel/push"
	pusher := NewPusher(cfg, url, builder, &SharedStatus{}, nil)

	err := pusher.PushOnce(context.Background())

	var statusErr *StatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("got %v", err)
	}
	day := 24 * time.Hour
	if statusErr.RetryAfter == nil || *statusErr.RetryAfter != day {
		t.Fatalf("retry after %v", statusErr.RetryAfter)
	}
	if want := "push to " + url + ` returned 410: {"message":"Server not found"}`; err.Error() != want {
		t.Fatalf("got %q", err.Error())
	}
	if request.Method != http.MethodPost || request.URL.Path != "/api/v1/sentinel/push" || request.ProtoMajor != 1 {
		t.Fatalf("%s %s %s", request.Method, request.URL.Path, request.Proto)
	}
	wantHeaders := map[string]string{
		"Content-Type":       "application/json",
		"Accept":             "application/json",
		"X-Sentinel-Version": cfg.Version,
		"Authorization":      "Bearer test-token",
		"Content-Length":     strconv.Itoa(len(body)),
	}
	for name, want := range wantHeaders {
		if got := request.Header.Get(name); got != want {
			t.Errorf("%s: got %q want %q", name, got, want)
		}
	}
	for _, name := range []string{"User-Agent", "Accept-Encoding"} {
		if _, present := request.Header[name]; present {
			t.Errorf("unexpected header %s: %q", name, request.Header.Get(name))
		}
	}
	if !bytes.HasPrefix(body, []byte(`{"container_storage":[{"id":"web"`)) {
		t.Fatalf("body %s", body)
	}
}

func TestParseRetryAfter(t *testing.T) {
	seconds := func(n int64) *time.Duration { d := time.Duration(n) * time.Second; return &d }
	cases := map[string]*time.Duration{
		"3600":                          seconds(3600),
		" 300 ":                         seconds(300),
		"+5":                            seconds(5),
		"0":                             seconds(0),
		"86401":                         seconds(86400),
		"99999999999999999999":          nil,
		"18446744073709551615":          seconds(86400),
		"-1":                            nil,
		"++1":                           nil,
		"":                              nil,
		"Wed, 21 Oct 2015 07:28:00 GMT": nil,
		"1.5":                           nil,
		"5\x80":                         nil,
	}
	for input, want := range cases {
		got := parseRetryAfter(input)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%q: got %v want %v", input, got, want)
		}
	}
}

func TestFormatFloatMatchesSerdeJson(t *testing.T) {
	cases := map[float64]string{
		3:       "3.0",
		21.25:   "21.25",
		0.1:     "0.1",
		-0.5:    "-0.5",
		1e16:    "1e+16",
		1e15:    "1000000000000000.0",
		0.00001: "0.00001",
		1e-6:    "1e-6",
		1.5e300: "1.5e+300",
	}
	for value, want := range cases {
		if got := formatFloat(value); got != want {
			t.Errorf("%v: got %s want %s", value, got, want)
		}
	}
}

func TestTruncateCharsCountsRunes(t *testing.T) {
	if got := truncateChars("aéb", 2); got != "aé" {
		t.Fatal(got)
	}
	if got := truncateChars("ab", 5); got != "ab" {
		t.Fatal(got)
	}
}
