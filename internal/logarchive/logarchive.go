// Package logarchive archives the logs of Coolify-managed containers to
// files, so Coolify can read them over SSH after Docker removes the container
// and its json log. One goroutine follows each running container; one loop
// owns the set of followed containers, the Docker event stream, and the
// retention sweep.
package logarchive

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
)

const (
	sweepInterval = 10 * time.Minute
	// exitWait is how long a finished log stream waits for the `die` event
	// that carries the exit code.
	exitWait = 10 * time.Second
	// firstFollowTail is the lines fetched for a container with no archive
	// yet, so a long-running container does not dump its whole history at
	// Sentinel's first start.
	firstFollowTail = "10000"
	maxBackoff      = 30 * time.Second
	// retryDelay is how long a failed follower keeps its container followed,
	// so a failure that repeats at once (an unwritable archive, a logging
	// driver Docker cannot read) is retried at this pace and not in a busy
	// loop.
	retryDelay    = 30 * time.Second
	managedFilter = "coolify.managed=true"
)

type exit struct {
	// at is when Docker saw the container die, on Docker's clock.
	at        Timestamp
	code      int64
	oomKilled bool
}

type followed struct {
	// since is when the follower started. A `die` before it is from an
	// earlier run, replayed when the event stream reconnects.
	since Timestamp
	path  string
	// exits holds at most the first exit; the follower reads only one.
	exits chan exit
}

type LogArchive struct {
	// docker is for the log and event streams.
	docker *client.Client
	// api is for list and inspect, with a timeout, so a hung daemon cannot
	// stall the run loop.
	api          *client.Client
	root         string
	maxFileBytes uint64
	limits       limits
}

func New(settings config.LogArchiveSettings) (*LogArchive, error) {
	streaming, err := docker.StreamingClient()
	if err != nil {
		return nil, err
	}
	api, err := docker.RequestClient()
	if err != nil {
		streaming.Close()
		return nil, err
	}
	const mb = 1024 * 1024
	return &LogArchive{
		docker:       streaming,
		api:          api,
		root:         settings.Dir,
		maxFileBytes: saturatingMul(settings.MaxFileMB, mb),
		limits: limits{
			maxAge:        retentionAge(settings.RetentionDays),
			maxTotalBytes: saturatingMul(settings.MaxTotalMB, mb),
		},
	}, nil
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > math.MaxUint64/a {
		return math.MaxUint64
	}
	return a * b
}

// retentionAge caps at the largest Duration (about 292 years); a file is
// never that old.
func retentionAge(days uint32) time.Duration {
	const day = 24 * time.Hour
	if int64(days) > int64(math.MaxInt64/day) {
		return math.MaxInt64
	}
	return time.Duration(days) * day
}

// state is owned by the run loop alone.
type state struct {
	followed map[string]*followed
	// finished receives the id of each follower that ends.
	finished      chan string
	tasks         sync.WaitGroup
	oomKilled     map[string]bool
	lastEventSecs *int64
}

func newState() *state {
	return &state{
		followed:  map[string]*followed{},
		finished:  make(chan string),
		oomKilled: map[string]bool{},
	}
}

// Run archives logs until ctx is done, then waits for every follower to
// flush its file.
func (a *LogArchive) Run(ctx context.Context) {
	defer a.docker.Close()
	defer a.api.Close()
	slog.Info("container log archive started", "dir", a.root)
	if err := createPrivateDir(a.root); err != nil {
		slog.Warn("cannot create the container log archive directory", "error", err, "dir", a.root)
	}

	s := newState()
	defer s.tasks.Wait()
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	stream, stop := a.events(ctx, nil)
	defer func() { stop() }()
	backoff := time.Second
	a.reconcile(ctx, s)
	a.sweep(s)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sweep(s)
		case id := <-s.finished:
			delete(s.followed, id)
			// A container restarted while its old stream drained was not
			// followed again on `start`.
			a.reconcile(ctx, s)
		case event := <-stream.Messages:
			backoff = time.Second
			a.handleEvent(ctx, event, s)
		case err := <-stream.Err:
			if err == nil || errors.Is(err, io.EOF) {
				slog.Warn("docker event stream ended, reconnecting")
			} else {
				slog.Warn("docker event stream failed, reconnecting", "error", err)
			}
			stop()
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, maxBackoff)
			stream, stop = a.events(ctx, s.lastEventSecs)
			a.reconcile(ctx, s)
		}
	}
}

func (a *LogArchive) events(ctx context.Context, sinceSecs *int64) (client.EventsResult, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	options := client.EventsListOptions{
		Filters: make(client.Filters).
			Add("type", "container").
			Add("event", "start", "die", "destroy", "oom").
			Add("label", managedFilter),
	}
	if sinceSecs != nil {
		options.Since = strconv.FormatInt(*sinceSecs, 10)
	}
	return a.docker.Events(ctx, options), cancel
}

func (a *LogArchive) handleEvent(ctx context.Context, event events.Message, s *state) {
	if event.Time != 0 {
		secs := event.Time
		s.lastEventSecs = &secs
	}
	id := event.Actor.ID
	if id == "" {
		return
	}
	attributes := event.Actor.Attributes
	switch event.Action {
	case events.ActionStart:
		if target, ok := targetFromContainer(id, attributes["name"], attributes); ok {
			a.follow(ctx, target, s)
		}
	case events.ActionOOM:
		s.oomKilled[id] = true
	case events.ActionDie:
		oomKilled := s.oomKilled[id] || attributes["oomKilled"] == "true"
		delete(s.oomKilled, id)
		code, err := strconv.ParseInt(attributes["exitCode"], 10, 64)
		var at Timestamp
		switch {
		case event.TimeNano != 0:
			at = timestampFromUnixNanos(event.TimeNano)
		case event.Time != 0:
			at = timestampFromUnixNanos(event.Time * 1_000_000_000)
		default:
			at = now()
		}
		f, ok := s.followed[id]
		if err != nil || !ok || at.Compare(f.since) < 0 {
			return
		}
		select {
		case f.exits <- exit{at: at, code: code, oomKilled: oomKilled}:
		default:
		}
	case events.ActionDestroy:
		delete(s.oomKilled, id)
	}
}

// reconcile follows every running managed container that is not followed
// yet.
func (a *LogArchive) reconcile(ctx context.Context, s *state) {
	list, err := a.api.ContainerList(ctx, client.ContainerListOptions{
		Filters: make(client.Filters).
			Add("label", managedFilter).
			Add("status", "running"),
	})
	if err != nil {
		slog.Warn("cannot list containers to archive their logs", "error", err)
		return
	}
	for _, c := range list.Items {
		name := ""
		if len(c.Names) > 0 {
			name = c.Names[0]
		}
		if target, ok := targetFromContainer(c.ID, name, c.Labels); ok {
			a.follow(ctx, target, s)
		}
	}
}

func (a *LogArchive) follow(ctx context.Context, target Target, s *state) {
	if _, ok := s.followed[target.ID]; ok {
		return
	}
	path := target.Path(a.root)
	exits := make(chan exit, 1)
	s.followed[target.ID] = &followed{since: now(), path: path, exits: exits}
	f := &follower{
		docker:       a.docker,
		api:          a.api,
		path:         path,
		maxFileBytes: a.maxFileBytes,
		exits:        exits,
	}
	s.tasks.Go(func() {
		if err := f.run(ctx, target); err != nil {
			slog.Warn("container log archive stopped, retrying", "error", err, "container", target.Name)
			select {
			case <-ctx.Done():
			case <-time.After(retryDelay):
			}
		}
		select {
		case s.finished <- target.ID:
		case <-ctx.Done():
		}
	})
}

func (a *LogArchive) sweep(s *state) {
	paths := make(map[string]bool, len(s.followed))
	for _, f := range s.followed {
		paths[f.path] = true
	}
	deleted, err := sweep(a.root, paths, a.limits)
	switch {
	case err != nil:
		slog.Warn("container log archive retention pass failed", "error", err)
	case deleted > 0:
		slog.Info("container log archive retention pass complete", "deleted", deleted)
	}
}

type follower struct {
	docker       *client.Client
	api          *client.Client
	path         string
	maxFileBytes uint64
	exits        <-chan exit
}

func (f *follower) run(ctx context.Context, target Target) error {
	// Lines up to the archive's last timestamp are already written: by an
	// earlier Sentinel run, or before the container restarted.
	resume, resumed := readResumePoint(f.path)
	options := client.ContainerLogsOptions{
		Follow:     true,
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Tail:       firstFollowTail,
	}
	if resumed {
		options.Tail = "all"
		// The Rust client sent since as an i32 and 0 when it did not fit.
		if resume.secs > 0 && resume.secs <= math.MaxInt32 {
			options.Since = strconv.FormatInt(resume.secs, 10)
		}
	}
	writer, err := openArchiveWriter(f.path, f.maxFileBytes)
	if err != nil {
		return err
	}
	defer writer.close()

	stream, err := f.docker.ContainerLogs(ctx, target.ID, options)
	if err != nil {
		return f.stopped(ctx, writer, err)
	}
	defer stream.Close()
	slog.Debug("archiving container logs", "container", target.Name, "path", f.path)

	frames := newFrameReader(stream)
	var lastAt *Timestamp
	for {
		message, err := frames.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return f.stopped(ctx, writer, err)
		}
		for _, r := range parseChunk(message, now()) {
			if resumed && r.at.Compare(resume) <= 0 {
				continue
			}
			if err := writer.writeLine(r.line()); err != nil {
				return err
			}
			lastAt = &r.at
		}
		if !frames.buffered() {
			if err := writer.flush(); err != nil {
				return err
			}
		}
	}
	if err := writer.flush(); err != nil {
		return err
	}

	var e exit
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(exitWait):
		return nil
	case e = <-f.exits:
	}
	oomKilled := e.oomKilled || f.inspectOOMKilled(context.WithoutCancel(ctx), target.ID)
	// Lines drained after the `die` can carry a later timestamp; the marker
	// must not be older than them, as it is the resume point.
	at := e.at
	if lastAt != nil && lastAt.Compare(at) > 0 {
		at = *lastAt
	}
	if err := writer.writeLine(exitMarker(at, e.code, oomKilled)); err != nil {
		return err
	}
	return writer.flush()
}

// stopped flushes what was archived and ends the follower: cleanly on
// shutdown, else with err.
func (f *follower) stopped(ctx context.Context, writer *archiveWriter, err error) error {
	if flushErr := writer.flush(); flushErr != nil {
		return flushErr
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (f *follower) inspectOOMKilled(ctx context.Context, id string) bool {
	res, err := f.api.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil || res.Container.State == nil {
		return false
	}
	return res.Container.State.OOMKilled
}
