package docker

import (
	"sync"
	"time"
)

// inspectTTL bounds how long a cached inspect stays valid while the container
// state is unchanged, so it is the most that health can lag behind.
const inspectTTL = 30 * time.Second

type inspectResult struct {
	HealthStatus string
	RestartCount uint64
}

type inspectEntry struct {
	state     string
	value     inspectResult
	fetchedAt time.Time
}

// inspectCache lets the collector and push share one inspect per container.
type inspectCache struct {
	mu      sync.Mutex
	entries map[string]inspectEntry
}

// get misses when the id is new, its state changed, or the entry is older
// than inspectTTL.
func (c *inspectCache) get(id, state string, now time.Time) (inspectResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok || e.state != state || now.Sub(e.fetchedAt) >= inspectTTL {
		return inspectResult{}, false
	}
	return e.value, true
}

func (c *inspectCache) insert(id, state string, v inspectResult, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]inspectEntry)
	}
	c.entries[id] = inspectEntry{state: state, value: v, fetchedAt: now}
}

// retainIDs drops containers Docker no longer lists.
func (c *inspectCache) retainIDs(live map[string]struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range c.entries {
		if _, ok := live[id]; !ok {
			delete(c.entries, id)
		}
	}
}
