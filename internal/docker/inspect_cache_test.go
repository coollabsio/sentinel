package docker

import (
	"testing"
	"time"
)

func cacheWith(id, state string, at time.Time) *inspectCache {
	c := &inspectCache{}
	c.insert(id, state, inspectResult{"healthy", 2}, at)
	return c
}

func TestFreshEntryWithSameStateIsAHit(t *testing.T) {
	now := time.Now()
	v, ok := cacheWith("a", "running", now).get("a", "running", now.Add(29*time.Second))
	if !ok || v != (inspectResult{"healthy", 2}) {
		t.Fatalf("got %+v %v", v, ok)
	}
}

func TestUnknownIdIsAMiss(t *testing.T) {
	now := time.Now()
	if _, ok := cacheWith("a", "running", now).get("b", "running", now); ok {
		t.Fatal("hit")
	}
}

func TestStateChangeIsAMiss(t *testing.T) {
	now := time.Now()
	if _, ok := cacheWith("a", "running", now).get("a", "exited", now); ok {
		t.Fatal("hit")
	}
}

func TestEntryOlderThanTtlIsAMiss(t *testing.T) {
	now := time.Now()
	if _, ok := cacheWith("a", "running", now).get("a", "running", now.Add(inspectTTL)); ok {
		t.Fatal("hit")
	}
}

func TestRetainDropsUnlistedIds(t *testing.T) {
	now := time.Now()
	c := cacheWith("a", "running", now)
	c.insert("b", "running", inspectResult{"none", 0}, now)
	c.retainIDs(map[string]struct{}{"b": {}})
	if _, ok := c.get("a", "running", now); ok {
		t.Fatal("a still cached")
	}
	if _, ok := c.get("b", "running", now); !ok {
		t.Fatal("b dropped")
	}
}
