package api

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
)

// epState is endpoints.rs's state(debug): two cpu rows and one memory row.
func epState(t *testing.T, debug bool) *State {
	t.Helper()
	st := memoryStore(t)
	trMust(t, st.InsertCPU(1_700_000_000_000, 42.5))
	trMust(t, st.InsertCPU(1_700_000_005_000, 43.25))
	trMust(t, st.InsertMemory(store.MemRow{
		Time: 1_700_000_000_000, Total: 16_000_000_000, Available: 8_000_000_000,
		Used: 7_000_000_000, UsedPercent: 43.75, Free: 1_000_000_000,
	}))
	state := testState(t, st, nil)
	state.Config.Debug = debug
	return state
}

// epGet sends a GET with an optional bearer token.
func epGet(t *testing.T, s *State, uri string, token *string) (int, any) {
	t.Helper()
	var h http.Header
	if token != nil {
		h = bearer(*token)
	}
	rec := do(Router(s), http.MethodGet, uri, h)
	return rec.Code, decodeJSON(rec.Body.Bytes())
}

func epTok(s string) *string { return &s }

func epErrorContains(t *testing.T, j any, sub, uri string) {
	t.Helper()
	msg, isStr := trAt(j, "error").(string)
	if !isStr || !strings.Contains(msg, sub) {
		t.Errorf("%s: error %v does not contain %q", uri, trAt(j, "error"), sub)
	}
}

func TestInternalErrorsDoNotExposeTheUnderlyingMessage(t *testing.T) {
	resp := internalError(errors.New("/app/db/metrics.sqlite is corrupt"))
	trStatus(t, resp.status, http.StatusInternalServerError)
	body := decodeJSON(resp.body)
	trStr(t, trAt(body, "error"), "Internal server error")
	if strings.Contains(string(resp.body), "metrics.sqlite") {
		t.Errorf("body leaks the cause: %s", resp.body)
	}
}

func TestHealthAndVersionArePublicPlainText(t *testing.T) {
	rec := do(Router(epState(t, false)), http.MethodGet, "/api/health", nil)
	trStatus(t, rec.Code, http.StatusOK)
	if body := rec.Body.String(); body != "ok" {
		t.Errorf("health body %q, want ok", body)
	}

	rec = do(Router(epState(t, false)), http.MethodGet, "/api/version", nil)
	trStatus(t, rec.Code, http.StatusOK)
	if rec.Body.Len() == 0 {
		t.Error("version body is empty")
	}
}

func TestProtectedRoutesRequireTheBearerToken(t *testing.T) {
	s, _ := epGet(t, epState(t, false), "/api/cpu/history", nil)
	trStatus(t, s, http.StatusUnauthorized)
	s, _ = epGet(t, epState(t, false), "/api/cpu/history", epTok("wrong"))
	trStatus(t, s, http.StatusUnauthorized)
	s, _ = epGet(t, epState(t, false), "/api/cpu/history", epTok(testToken))
	trStatus(t, s, http.StatusOK)
}

func TestCpuHistoryReturnsStringsOrderedAscending(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/cpu/history")
	trStatus(t, s, http.StatusOK)
	arr := trArr(t, j)
	if len(arr) != 2 {
		t.Fatalf("%d rows, want 2", len(arr))
	}
	trStr(t, trAt(arr[0], "time"), "1700000000000")
	trStr(t, trAt(arr[0], "percent"), "42.50", "percent is a 2dp string")
	trStr(t, trAt(arr[1], "time"), "1700000005000")
	if trHas(arr[0], "human_friendly_time") {
		t.Error("human_friendly_time present without debug")
	}
}

func TestCpuHistoryHonoursFromAndTo(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/cpu/history?from=2023-11-14T22:13:21Z&to=2030-01-01T00:00:00Z")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 1 {
		t.Errorf("%d rows, want 1: only the later sample matches", n)
	}
}

// An empty from or to falls back to the default rather than 400.
func TestEmptyFromAndToFallBackToTheDefaults(t *testing.T) {
	for _, c := range []struct {
		uri      string
		expected int
	}{
		{"/api/cpu/history?from=&to=", 2},
		{"/api/cpu/history?from=", 2},
		{"/api/cpu/history?to=", 2},
		{"/api/memory/history?from=&to=", 1},
	} {
		s, j := getJSON(t, epState(t, false), c.uri)
		trStatus(t, s, http.StatusOK, c.uri)
		if n := len(trArr(t, j)); n != c.expected {
			t.Errorf("%s: %d rows, want %d (full history)", c.uri, n, c.expected)
		}
	}
}

func TestCpuHistoryRejectsBadDates(t *testing.T) {
	for _, uri := range []string{
		"/api/cpu/history?from=nonsense",
		"/api/cpu/history?to=2023-13-45T99:99:99Z",
	} {
		s, j := getJSON(t, epState(t, false), uri)
		trStatus(t, s, http.StatusBadRequest, uri)
		epErrorContains(t, j, "Invalid", uri)
	}
}

func TestHistoryBucketMsAveragesRowsPerWindow(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/cpu/history?bucket_ms=10000")
	trStatus(t, s, http.StatusOK)
	arr := trArr(t, j)
	if len(arr) != 1 {
		t.Fatalf("%d rows, want 1: both samples share one 10s window", len(arr))
	}
	trStr(t, trAt(arr[0], "time"), "1700000000000")

	s, j = getJSON(t, epState(t, false), "/api/cpu/history?bucket_ms=")
	trStatus(t, s, http.StatusOK)
	if n := len(trArr(t, j)); n != 2 {
		t.Errorf("%d rows, want 2: empty bucket_ms means raw rows", n)
	}
}

func TestHistoryRejectsBadBucketMs(t *testing.T) {
	for _, uri := range []string{
		"/api/cpu/history?bucket_ms=0",
		"/api/memory/history?bucket_ms=-5",
		"/api/disk/history?bucket_ms=abc",
	} {
		s, j := getJSON(t, epState(t, false), uri)
		trStatus(t, s, http.StatusBadRequest, uri)
		epErrorContains(t, j, "bucket_ms", uri)
	}
}

func TestDiskHistoryFiltersByMount(t *testing.T) {
	state := epState(t, false)
	disk := func(mount string) store.DiskSample {
		return store.DiskSample{Mount: mount, Total: 100, Used: 60, Available: 40, UsedPercent: 60.0}
	}
	trMust(t, state.Store.InsertDiskBatch(1_700_000_000_000, []store.DiskSample{disk("/"), disk("/data"), disk("/boot")}))
	mounts := func(j any) []string {
		out := []string{}
		for _, r := range trArr(t, j) {
			out = append(out, trAt(r, "mount").(string))
		}
		return out
	}

	for _, uri := range []string{
		"/api/disk/history?mount=%2F,%2Fdata",
		"/api/disk/history?mount=%2F,,%2Fdata&bucket_ms=60000",
		// Coolify encodes the commas.
		"/api/disk/history?bucket_ms=60000&mount=%2F%2C%2Fapp%2Fdb%2C%2Fdata%2Fcoolify%2C%2Fdata",
	} {
		s, j := getJSON(t, state, uri)
		trStatus(t, s, http.StatusOK, uri)
		if got := mounts(j); !reflect.DeepEqual(got, []string{"/", "/data"}) {
			t.Errorf("%s: mounts %v", uri, got)
		}
	}
	for _, uri := range []string{"/api/disk/history", "/api/disk/history?mount="} {
		s, j := getJSON(t, state, uri)
		trStatus(t, s, http.StatusOK, uri)
		if got := mounts(j); !reflect.DeepEqual(got, []string{"/", "/boot", "/data"}) {
			t.Errorf("%s: mounts %v", uri, got)
		}
	}
}

func TestDiskHistoryLimitsMountCount(t *testing.T) {
	list := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("%%2Fm%d", i)
		}
		return strings.Join(parts, ",")
	}

	// Duplicates collapse, so they never count against the limit.
	dupes := strings.Repeat("%2F,", 4999) + "%2F"
	s, _ := getJSON(t, epState(t, false), "/api/disk/history?mount="+dupes)
	trStatus(t, s, http.StatusOK)

	s, _ = getJSON(t, epState(t, false), "/api/disk/history?mount="+list(1000))
	trStatus(t, s, http.StatusOK)

	s, j := getJSON(t, epState(t, false), "/api/disk/history?mount="+list(1001))
	trStatus(t, s, http.StatusBadRequest)
	epErrorContains(t, j, "mount", "1001 mounts")
}

func TestCpuHistoryReturnsEmptyArrayNotNull(t *testing.T) {
	s, j := getJSON(t, testState(t, memoryStore(t), nil), "/api/cpu/history")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `[]`, "must be [] never null")
}

func TestCpuCurrentReturnsPercentAsANumber(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/cpu/current")
	trStatus(t, s, http.StatusOK)
	if _, isStr := trAt(j, "time").(string); !isStr {
		t.Errorf("time is not a string: %v", trAt(j, "time"))
	}
	trF64(t, trAt(j, "percent")) // /api/cpu/current returns a NUMBER, unlike /api/cpu/history
}

func TestMemoryHistoryUsesNumericFieldsAndCamelCase(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/memory/history")
	trStatus(t, s, http.StatusOK)
	row := trAt(j, 0)
	trStr(t, trAt(row, "time"), "1700000000000")
	trInt(t, trAt(row, "total"), 16_000_000_000)
	trFloat(t, trAt(row, "usedPercent"), 43.75)
	if trHas(row, "used_percent") {
		t.Error("used_percent must be camelCase")
	}
}

func TestMemoryCurrentIsInternallyConsistent(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/memory/current")
	trStatus(t, s, http.StatusOK)
	if _, isStr := trAt(j, "time").(string); !isStr {
		t.Errorf("time is not a string: %v", trAt(j, "time"))
	}
	if trUint(t, trAt(j, "total")) == 0 {
		t.Error("total must be > 0")
	}
	trF64(t, trAt(j, "usedPercent"))
}

func TestDebugModeAddsHumanFriendlyTime(t *testing.T) {
	s, j := getJSON(t, epState(t, true), "/api/cpu/history")
	trStatus(t, s, http.StatusOK)
	trStr(t, trAt(j, 0, "human_friendly_time"), "2023-11-14T22:13:20Z")
}

func TestPushStatusRequiresTheBearerToken(t *testing.T) {
	s, _ := epGet(t, epState(t, false), "/api/push-status", nil)
	trStatus(t, s, http.StatusUnauthorized)
	s, _ = epGet(t, epState(t, false), "/api/push-status", epTok("wrong"))
	trStatus(t, s, http.StatusUnauthorized)
}

func TestPushPayloadRequiresTheBearerToken(t *testing.T) {
	s, _ := epGet(t, epState(t, false), "/api/push-payload", nil)
	trStatus(t, s, http.StatusUnauthorized)
	s, _ = epGet(t, epState(t, false), "/api/push-payload", epTok("wrong"))
	trStatus(t, s, http.StatusUnauthorized)
}

func TestPushStatusIsEmptyBeforeAnyAttempt(t *testing.T) {
	s, j := getJSON(t, epState(t, false), "/api/push-status")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `{
		"last_attempt_at": null,
		"last_success_at": null,
		"last_error": null,
		"last_status": null,
		"consecutive_failures": 0
	}`)
}

func TestPushStatusReportsTheLastAttempt(t *testing.T) {
	state := epState(t, false)
	okAt := time.Date(2026, 10, 4, 12, 0, 0, 123456789, time.UTC)
	failedAt := time.Date(2026, 10, 4, 12, 1, 0, 0, time.UTC)
	push.RecordAttempt(state.PushStatus, okAt, nil)
	push.RecordAttempt(state.PushStatus, failedAt, &push.StatusError{
		URL:    "https://coolify.example/api/v1/sentinel/push",
		Status: 401,
		Body:   "Unauthenticated.",
	})

	s, j := getJSON(t, state, "/api/push-status")
	trStatus(t, s, http.StatusOK)
	trJSON(t, j, `{
		"last_attempt_at": "2026-10-04T12:01:00Z",
		"last_success_at": "2026-10-04T12:00:00Z",
		"last_error": "push to https://coolify.example/api/v1/sentinel/push returned 401: Unauthenticated.",
		"last_status": 401,
		"consecutive_failures": 1
	}`)
}
