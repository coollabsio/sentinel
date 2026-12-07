package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
)

const testToken = "secret"

// memoryStore opens an in-memory metrics store closed with the test.
func memoryStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// memoryAnalytics opens an in-memory analytics store closed with the test.
func memoryAnalytics(t *testing.T) *store.AnalyticsStore {
	t.Helper()
	a, err := store.OpenAnalyticsInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

// testState is the Rust tests' AppState: token "secret", DEBUG off, a live
// HostSampler and a Docker client that is never reached unless a test asks
// for the push payload. analytics may be nil (traffic disabled).
func testState(t *testing.T, st *store.Store, analytics *store.AnalyticsStore) *State {
	t.Helper()
	cfg := config.LoadForTest()
	cfg.Token = testToken
	dc, err := docker.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dc.Close() })
	sampler := NewSampler(collector.NewHostSampler())
	return &State{
		Config:           cfg,
		Store:            st,
		Sampler:          sampler,
		Memory:           NewCachedMemory(sampler.SampleMemory()),
		Analytics:        analytics,
		GeoIPAttribution: &Attribution{},
		PushStatus:       &push.SharedStatus{},
		Payload:          push.NewPayloadBuilder(dc, st, HostSummaryJSON),
	}
}

// do sends one request to h. header may be nil.
func do(h http.Handler, method, uri string, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, uri, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

// getJSON sends an authorized GET to Router(s) and decodes the body, keeping
// number literals (json.Number). A body that is not JSON decodes to nil.
func getJSON(t *testing.T, s *State, uri string) (int, any) {
	t.Helper()
	rec := do(Router(s), http.MethodGet, uri, bearer(testToken))
	return rec.Code, decodeJSON(rec.Body.Bytes())
}

func decodeJSON(body []byte) any {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	return v
}
