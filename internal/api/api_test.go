package api

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/version"
)

func TestCachedMemoryReturnsTheLatestSnapshot(t *testing.T) {
	memory := func(used uint64) store.MemRow {
		return store.MemRow{Total: 100, Available: 100 - used, Used: used, UsedPercent: float64(used), Free: 100 - used}
	}
	cache := NewCachedMemory(memory(10))
	if got := cache.Get().Used; got != 10 {
		t.Fatalf("got %d", got)
	}
	cache.Set(memory(25))
	if got := cache.Get().Used; got != 25 {
		t.Fatalf("got %d", got)
	}
}

// openapi.json at the repo root is the frozen API contract.
type openapiDoc struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		SecuritySchemes map[string]json.RawMessage `json:"securitySchemes"`
	} `json:"components"`
}

func readOpenapi(t *testing.T) openapiDoc {
	t.Helper()
	data, err := os.ReadFile("../../openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc openapiDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// The spec documents every route the binary can serve, the bearer scheme is
// the default, and health and version opt out of it.
func TestOpenapiDocumentsEveryRoute(t *testing.T) {
	doc := readOpenapi(t)
	expected := []string{
		"/api/health", "/api/version", "/api/cpu/current", "/api/cpu/history",
		"/api/memory/current", "/api/memory/history", "/api/disk/current", "/api/disk/history",
		"/api/network/current", "/api/network/history", "/api/load/current", "/api/load/history",
		"/api/summary", "/api/push-status", "/api/push-payload", "/api/containers/current",
		"/api/container/{containerId}/cpu/history", "/api/container/{containerId}/memory/history",
		"/api/container/{containerId}/disk/current", "/api/container/{containerId}/disk/history",
		"/api/container/{containerId}/network/history",
		// DEBUG-gated at runtime, always documented.
		"/api/stats",
		"/api/traffic/apps", "/api/traffic/overview", "/api/traffic/paths",
		"/api/traffic/breakdown/{dimension}", "/api/traffic/series", "/api/traffic/dashboard",
		"/api/traffic/attribution",
		"/api/app/{uuid}/traffic/overview", "/api/app/{uuid}/traffic/paths",
		"/api/app/{uuid}/traffic/breakdown/{dimension}", "/api/app/{uuid}/traffic/series",
		"/api/app/{uuid}/traffic/dashboard",
		"/api/resource/{uuid}/traffic/overview", "/api/resource/{uuid}/traffic/paths",
		"/api/resource/{uuid}/traffic/breakdown/{dimension}", "/api/resource/{uuid}/traffic/series",
		"/api/resource/{uuid}/traffic/dashboard",
	}
	for _, p := range expected {
		if _, ok := doc.Paths[p]; !ok {
			t.Errorf("spec is missing %s", p)
		}
	}
	if len(doc.Paths) != len(expected) {
		t.Errorf("spec has %d paths, want %d", len(doc.Paths), len(expected))
	}
	if _, ok := doc.Components.SecuritySchemes["bearerAuth"]; !ok {
		t.Error("bearerAuth security scheme missing")
	}
	for _, public := range []string{"/api/health", "/api/version"} {
		var op struct {
			Security []map[string]any `json:"security"`
		}
		if err := json.Unmarshal(doc.Paths[public]["get"], &op); err != nil {
			t.Fatal(err)
		}
		if len(op.Security) == 0 || slices.ContainsFunc(op.Security, func(r map[string]any) bool { return len(r) != 0 }) {
			t.Errorf("%s must be publicly accessible (empty security requirement): %v", public, op.Security)
		}
	}
}

// Replaces the Rust check that openapi.json equals the spec generated from
// the route annotations: Go has no generator, so the frozen spec is checked
// against the router. The router (with DEBUG, which adds /api/stats) serves
// exactly the spec's paths, each with GET only, and the spec's version is
// the release version.
func TestOpenapiJsonIsUpToDate(t *testing.T) {
	doc := readOpenapi(t)
	if doc.Info.Version != version.Package {
		t.Errorf("openapi.json info.version = %s, want %s (version.Package)", doc.Info.Version, version.Package)
	}

	st := testState(t, memoryStore(t), memoryAnalytics(t))
	st.Config.Debug = true
	var served []string
	for _, rt := range (&server{State: st, debug: true}).routes() {
		served = append(served, rt.pattern)
	}
	var documented []string
	for path, ops := range doc.Paths {
		documented = append(documented, path)
		for method := range ops {
			if method != "get" {
				t.Errorf("%s documents %s; the router serves GET only", path, method)
			}
		}
	}
	slices.Sort(served)
	slices.Sort(documented)
	if !slices.Equal(served, documented) {
		t.Errorf("router paths and openapi.json paths differ:\nrouter:  %v\nopenapi: %v", served, documented)
	}

	// Each documented operation reaches a handler, and no other method does.
	h := Router(st)
	for _, path := range documented {
		uri := path
		for _, p := range []string{"{containerId}", "{uuid}", "{dimension}"} {
			uri = strings.ReplaceAll(uri, p, "x")
		}
		if rec := do(h, http.MethodGet, uri, bearer(testToken)); rec.Code == http.StatusNotFound && rec.Body.Len() == 0 {
			t.Errorf("GET %s is not routed", uri)
		}
		if rec := do(h, http.MethodPost, uri, bearer(testToken)); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d, want 405", uri, rec.Code)
		}
	}
}
