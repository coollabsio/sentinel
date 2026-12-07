// Package api is the Sentinel HTTP API: host, container, push and traffic
// endpoints behind a bearer token, with the routing, status codes and bytes
// of the Rust axum server it replaces.
package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
)

const (
	MaxConcurrentHistoryQueries   = 8
	MaxConcurrentAnalyticsQueries = 8
)

// CachedMemory is the host memory snapshot that a ticker refreshes, so HTTP
// requests never read /proc/meminfo.
type CachedMemory struct {
	mu  sync.RWMutex
	row store.MemRow
}

func NewCachedMemory(row store.MemRow) *CachedMemory {
	return &CachedMemory{row: row}
}

func (c *CachedMemory) Get() store.MemRow {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.row
}

func (c *CachedMemory) Set(row store.MemRow) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.row = row
}

// Sampler is a HostSampler shared by /api/cpu/current and the memory
// refresher. CPU readings are differential, so both use one warm instance:
// /api/cpu/current reports usage since the previous CPU refresh.
type Sampler struct {
	mu sync.Mutex
	s  *collector.HostSampler
}

func NewSampler(s *collector.HostSampler) *Sampler {
	return &Sampler{s: s}
}

func (s *Sampler) SampleCPU() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.SampleCPU()
}

func (s *Sampler) SampleMemory() store.MemRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.SampleMemory()
}

// Attribution is the license attribution of the active GeoIP source, or nil.
// The GeoIP refresh can swap the source, so it is rewritable.
type Attribution struct {
	v atomic.Pointer[string]
}

func (a *Attribution) Set(value *string) { a.v.Store(value) }

func (a *Attribution) Get() *string { return a.v.Load() }

// State is what the handlers share. Analytics is nil when traffic analytics
// is disabled or its database failed to open; the traffic routes then
// answer 404.
type State struct {
	Config           *config.Config
	Store            *store.Store
	Sampler          *Sampler
	Memory           *CachedMemory
	Analytics        *store.AnalyticsStore
	GeoIPAttribution *Attribution
	PushStatus       *push.SharedStatus
	Payload          *push.PayloadBuilder
}

// Serve serves h on ln until ctx ends, then stops accepting and waits for
// the open requests to finish. A clean shutdown returns nil.
func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h}
	serving := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			_ = srv.Shutdown(context.WithoutCancel(ctx))
		case <-serving:
		}
	}()
	err := srv.Serve(ln)
	close(serving)
	<-stopped
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// StartupRouter serves the public health and version endpoints while the
// metrics store opens. A legacy schema migration can take minutes, and a
// failed health check during it makes Coolify restart Sentinel, which rolls
// the migration back. Other paths answer 503.
func StartupRouter(version string) http.Handler {
	table := []route{
		{pattern: "/api/health", handle: func(*request) response { return text("ok") }},
		{pattern: "/api/version", handle: func(*request) response { return text(version) }},
	}
	return &router{
		routes:   compile(table),
		fallback: response{status: http.StatusServiceUnavailable},
	}
}
