package logarchive

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

const id = "0123456789abcdef"

// testArchive has Docker clients that fail every request: the socket path is
// a plain file.
func testArchive(t *testing.T) *LogArchive {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "docker.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(client.WithHost("unix://" + socket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &LogArchive{
		docker:       c,
		api:          c,
		root:         t.TempDir(),
		maxFileBytes: 1024,
		limits:       limits{maxAge: time.Minute, maxTotalBytes: 1024},
	}
}

func testTarget(t *testing.T) Target {
	target, ok := targetFromContainer(id, "web", map[string]string{
		"coolify.managed":         "true",
		"coolify.applicationUuid": "app1",
	})
	if !ok {
		t.Fatal("not a target")
	}
	return target
}

// followedSince follows id without a follower and returns its exits.
func followedSince(s *state, since Timestamp) chan exit {
	exits := make(chan exit, 1)
	s.followed[id] = &followed{since: since, exits: exits}
	return exits
}

func event(action events.Action, timeNano int64, attributes map[string]string) events.Message {
	return events.Message{
		Action:   action,
		Actor:    events.Actor{ID: id, Attributes: attributes},
		Time:     timeNano / 1_000_000_000,
		TimeNano: timeNano,
	}
}

const since = 1_793_096_130_000_000_000

func TestSendsTheExitOfAFollowedContainer(t *testing.T) {
	a := testArchive(t)
	s := newState()
	exits := followedSince(s, timestampFromUnixNanos(since))

	a.handleEvent(t.Context(), event(events.ActionOOM, since+1, nil), s)
	a.handleEvent(t.Context(), event(events.ActionDie, since+2, map[string]string{"exitCode": "137"}), s)

	select {
	case e := <-exits:
		if e.code != 137 || !e.oomKilled || e.at != timestampFromUnixNanos(since+2) {
			t.Errorf("exit = %+v", e)
		}
	default:
		t.Fatal("no exit sent")
	}
	if len(s.oomKilled) != 0 {
		t.Errorf("oomKilled = %v", s.oomKilled)
	}
	if s.lastEventSecs == nil || *s.lastEventSecs != since/1_000_000_000 {
		t.Errorf("lastEventSecs = %v", s.lastEventSecs)
	}
}

func TestDropsAReplayedExitOfAnEarlierRun(t *testing.T) {
	a := testArchive(t)
	s := newState()
	exits := followedSince(s, timestampFromUnixNanos(since))

	a.handleEvent(t.Context(), event(events.ActionDie, since-1, map[string]string{"exitCode": "1"}), s)
	select {
	case e := <-exits:
		t.Fatalf("replayed exit sent: %+v", e)
	default:
	}

	a.handleEvent(t.Context(), event(events.ActionDie, since+1, map[string]string{"exitCode": "0"}), s)
	select {
	case e := <-exits:
		if e.code != 0 {
			t.Errorf("code = %d", e.code)
		}
	default:
		t.Fatal("no exit sent")
	}
}

func TestAFailedFollowerWaitsBeforeItIsFollowedAgain(t *testing.T) {
	a := testArchive(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := newState()
	path := testTarget(t).Path(a.root)
	a.follow(ctx, testTarget(t), s)

	// The log stream fails at once: the archive file exists, the follower waits.
	for !exists(path) {
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-s.finished:
		t.Fatal("failed follower ended before the retry delay")
	case <-time.After(300 * time.Millisecond):
	}

	cancel()
	done := make(chan struct{})
	go func() { s.tasks.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not end the retry wait")
	}
}
