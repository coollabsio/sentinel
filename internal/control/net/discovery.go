package net

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	publishInterval = 15 * time.Second
	// startingPublishInterval is the publish interval while a workload health
	// check is still "starting", so ingress and DNS use a container soon
	// after its first passing check.
	startingPublishInterval = time.Second
	endpointTTLSeconds      = 120
	maxEndpoints            = 10_000
	managedLabel            = "coolify.managed"
	workloadLabel           = "coolify.workload"
	// replicaOfLabel is the workload whose endpoint a container of instance
	// n > 1 serves; its coolify.workload is the set ID <uuid>-<n> (decision
	// 0042).
	replicaOfLabel        = "coolify.replica-of"
	workloadNamespace     = "default"
	nodeNamespace         = "nodes"
	workloadNetworkPrefix = "coolify-"
	// drainDuration is how long a drained endpoint stays out of service
	// before its container stops, when another endpoint can take its
	// traffic: Corrosion replicates the change within about a second, every
	// ingress renderer reads it on its next pass, at most 5 s later, and a
	// cached internal DNS answer expires after its TTL (5 s).
	drainDuration = 7 * time.Second
	// servingElsewhereSQL counts the other serving endpoints of a workload.
	// Ingress and internal DNS both send its traffic there.
	servingElsewhereSQL = "SELECT COUNT(*) FROM workload_endpoints WHERE namespace = 'default' AND workload_id = ? AND state = 'running' AND health NOT IN ('unhealthy', 'starting') AND expires_at > unixepoch()"
)

var (
	allowedStates = []string{"configured", "created", "running", "paused", "restarting", "stopped", "exited", "dead", "removing"}
	allowedHealth = []string{"healthy", "unhealthy", "starting", "unknown"}
)

// drainWait is how long to wait before the container stops: only a workload
// with another serving endpoint has somewhere else to send its traffic.
func drainWait(servingElsewhere int64) time.Duration {
	if servingElsewhere > 0 {
		return drainDuration
	}
	return 0
}

// markDraining publishes draining containers as "removing", so ingress and
// DNS stop using them while they still run.
func (u *unit) markDraining(containers []*controlv1.ContainerObservation) {
	u.drainMu.Lock()
	defer u.drainMu.Unlock()
	for _, container := range containers {
		if u.draining[container.GetName()] {
			container.State = "removing"
		}
	}
}

// drainEndpoint takes the endpoint of container name out of service before it
// stops, and returns how long to wait so every ingress Node stops using it.
// Draining is best effort: a failure only means no wait. The endpoint stays
// drained until release.
func (u *unit) drainEndpoint(name string) (release func(), wait time.Duration) {
	u.drainMu.Lock()
	u.draining[name] = true
	u.drainMu.Unlock()
	release = func() {
		u.drainMu.Lock()
		delete(u.draining, name)
		u.drainMu.Unlock()
	}
	wait, err := u.drainedWait(name)
	if err != nil {
		slog.Warn("could not drain the endpoint before the container stops", "error", err, "container", name)
		wait = 0
	}
	return release, wait
}

func (u *unit) drainedWait(name string) (time.Duration, error) {
	if !isHost(u.root) {
		return 0, nil
	}
	identity, err := corrosion.ReadIdentity(u.root)
	if err != nil || identity == nil {
		return 0, err
	}
	inspected, err := host.OutputWithTimeout(exec.Command("podman", "container", "inspect", "--format",
		`{{ index .Config.Labels "`+workloadLabel+`" }}`+"\n"+`{{ index .Config.Labels "`+replicaOfLabel+`" }}`, name),
		host.PodmanQueryTimeout)
	if err != nil {
		return 0, errors.New("Podman is unavailable or did not answer.")
	}
	if !inspected.Success {
		return 0, nil
	}
	workloadID, ok := inspectedEndpointWorkloadID(host.Lossy(inspected.Stdout))
	if !ok {
		return 0, nil
	}
	outcome, err := u.publishOnce()
	if err != nil {
		return 0, err
	}
	if !outcome.published {
		return 0, nil
	}
	// The local Caddy drops the endpoint now: the renderer may not run while
	// this command blocks.
	if render := u.node.Ports.RenderIngress; render != nil {
		if err := render(); err != nil {
			slog.Warn("could not render the ingress configuration for a drain", "error", err)
		}
	}
	rows, err := corrosion.Query(identity.OwnerNodeIP, servingElsewhereSQL, workloadID)
	if err != nil {
		return 0, err
	}
	var serving int64
	if len(rows) > 0 {
		serving, _ = rows[0].I64(0)
	}
	return drainWait(serving), nil
}

// workloadEndpoint is one workload_endpoints row.
type workloadEndpoint struct {
	workloadID           string
	namespace            string
	ownerNodeIP          string
	containerIP          string
	state                string
	health               string
	updatedAtUnixSeconds int64
	expiresAtUnixSeconds int64
}

func (e workloadEndpoint) key() [4]string {
	return [4]string{e.namespace, e.workloadID, e.ownerNodeIP, e.containerIP}
}

// inspectedContainer is the workload IPv4 and health that podman inspect
// reports for a container.
type inspectedContainer struct {
	ip     *string
	health *string
}

// publishOutcome is what one publish did.
type publishOutcome struct {
	published bool
	// skipped is the reason when nothing was published.
	skipped   string
	endpoints int
	starting  bool
}

// nextPublishDelay is how long the publisher waits for its next pass.
func nextPublishDelay(outcome publishOutcome, err error) time.Duration {
	if err == nil && outcome.published && outcome.starting {
		return startingPublishInterval
	}
	return publishInterval
}

func validateWorkloadEndpoint(endpoint workloadEndpoint, expectedOwner string) error {
	if endpoint.ownerNodeIP != expectedOwner ||
		!host.ValidDiscoveryLabel(endpoint.workloadID) ||
		!host.ValidDiscoveryLabel(endpoint.namespace) ||
		!validIPv4(endpoint.ownerNodeIP) ||
		!validIPv4(endpoint.containerIP) ||
		!slices.Contains(allowedStates, endpoint.state) ||
		!slices.Contains(allowedHealth, endpoint.health) ||
		endpoint.updatedAtUnixSeconds <= 0 ||
		endpoint.expiresAtUnixSeconds <= endpoint.updatedAtUnixSeconds ||
		endpoint.expiresAtUnixSeconds-endpoint.updatedAtUnixSeconds > 3600 {
		return errors.New("A Corrosion endpoint is invalid or is not owned by this Node.")
	}
	return nil
}

// publishedWorkloadID is the workload ID of a container that should be
// published.
func publishedWorkloadID(container *controlv1.ContainerObservation) (string, bool) {
	if container.GetLabels()[managedLabel] != "true" {
		return "", false
	}
	return endpointWorkloadID(container.GetLabels()[workloadLabel], container.GetLabels()[replicaOfLabel])
}

// inspectedEndpointWorkloadID is the endpoint workload ID from the drain's
// podman inspect output: the coolify.workload line, then the
// coolify.replica-of line. Podman prints an absent label as an empty line.
func inspectedEndpointWorkloadID(output string) (string, bool) {
	lines := strings.Split(output, "\n")
	for len(lines) < 2 {
		lines = append(lines, "")
	}
	return endpointWorkloadID(strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]))
}

// endpointWorkloadID is the workload ID that a container's endpoint serves:
// coolify.replica-of when the container has a non-empty one, else
// coolify.workload. Both must be valid discovery labels. An empty
// coolify.replica-of counts as absent, as podman inspect prints an absent
// label as empty.
func endpointWorkloadID(workload, replicaOf string) (string, bool) {
	if !host.ValidDiscoveryLabel(workload) {
		return "", false
	}
	if replicaOf == "" {
		return workload, true
	}
	if !host.ValidDiscoveryLabel(replicaOf) {
		return "", false
	}
	return replicaOf, true
}

// parsePodmanInspect parses `podman inspect --format json` into the workload
// IPv4 and health of every container, keyed by full container ID.
func parsePodmanInspect(out []byte) (map[string]inspectedContainer, error) {
	invalid := errors.New("Podman returned invalid inspect data.")
	if !utf8.Valid(out) {
		return nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(out))
	decoder.UseNumber()
	var decoded any
	if decoder.Decode(&decoded) != nil {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	values, ok := decoded.([]any)
	if !ok {
		return nil, invalid
	}
	if len(values) > maxEndpoints {
		return nil, errors.New("Podman returned too many containers.")
	}
	containers := make(map[string]inspectedContainer, len(values))
	for _, value := range values {
		object, _ := value.(map[string]any)
		id, _ := object["Id"].(string)
		if id == "" {
			continue
		}
		var observed inspectedContainer
		networks, _ := pointer(value, "NetworkSettings", "Networks").(map[string]any)
		names := make([]string, 0, len(networks))
		for name := range networks {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if !strings.HasPrefix(name, workloadNetworkPrefix) {
				continue
			}
			text, _ := pointer(networks[name], "IPAddress").(string)
			if address, ok := host.ParseIPv4(text); ok && !address.IsUnspecified() {
				ip := address.String()
				observed.ip = &ip
				break
			}
		}
		for _, path := range [][]string{{"State", "Health", "Status"}, {"State", "Healthcheck", "Status"}} {
			if status, ok := pointer(value, path...).(string); ok {
				if status != "" {
					observed.health = &status
				}
				break
			}
		}
		containers[id] = observed
	}
	return containers, nil
}

// pointer follows object keys like a JSON pointer, or returns nil.
func pointer(value any, keys ...string) any {
	for _, key := range keys {
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = object[key]
	}
	return value
}

func normalizeState(state string) string {
	state = asciiLower(strings.TrimSpace(state))
	if slices.Contains(allowedStates, state) {
		return state
	}
	return "stopped"
}

func normalizeHealth(health *string) string {
	value := ""
	if health != nil {
		value = asciiLower(strings.TrimSpace(*health))
	}
	if slices.Contains(allowedHealth, value) {
		return value
	}
	return "unknown"
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// endpointRows is the deduplicated endpoint snapshot of this Node: one row
// for the Node itself, plus one per published workload container with a
// workload IP. The rows are sorted by their primary key.
func endpointRows(identity *corrosion.NodeIdentity, containers []*controlv1.ContainerObservation, inspected map[string]inspectedContainer, now int64) []workloadEndpoint {
	row := func(namespace, workloadID, ip, state, health string) workloadEndpoint {
		return workloadEndpoint{
			workloadID:           workloadID,
			namespace:            namespace,
			ownerNodeIP:          identity.OwnerNodeIP,
			containerIP:          ip,
			state:                state,
			health:               health,
			updatedAtUnixSeconds: now,
			expiresAtUnixSeconds: now + endpointTTLSeconds,
		}
	}
	rows := map[[4]string]workloadEndpoint{}
	node := row(nodeNamespace, identity.NodeName, identity.OwnerNodeIP, "running", "healthy")
	rows[node.key()] = node
	for _, container := range containers {
		workloadID, ok := publishedWorkloadID(container)
		if !ok {
			continue
		}
		observed, ok := inspected[container.GetRuntimeId()]
		if !ok || observed.ip == nil {
			continue
		}
		health := observed.health
		if health == nil {
			health = container.HealthStatus
		}
		endpoint := row(workloadNamespace, workloadID, *observed.ip, normalizeState(container.GetState()), normalizeHealth(health))
		// Two containers may briefly share a workload and IP during a
		// replace; prefer the running one so DNS keeps answering.
		if existing, ok := rows[endpoint.key()]; ok && (existing.state == "running" || endpoint.state != "running") {
			continue
		}
		rows[endpoint.key()] = endpoint
	}
	sorted := make([]workloadEndpoint, 0, len(rows))
	for _, endpoint := range rows {
		sorted = append(sorted, endpoint)
	}
	slices.SortFunc(sorted, func(a, b workloadEndpoint) int {
		ka, kb := a.key(), b.key()
		return slices.Compare(ka[:], kb[:])
	})
	return sorted
}

// publishTransaction upserts every current row and deletes this owner's
// rows that were not refreshed in this pass, in one Corrosion transaction.
func publishTransaction(ownerNodeIP string, rows []workloadEndpoint, now int64) ([]corrosion.Statement, error) {
	if !validIPv4(ownerNodeIP) || len(rows) > maxEndpoints || now <= 0 {
		return nil, errors.New("The Corrosion endpoint snapshot is invalid or is not owned by this Node.")
	}
	transaction := make([]corrosion.Statement, 0, len(rows)+1)
	for _, endpoint := range rows {
		if err := validateWorkloadEndpoint(endpoint, ownerNodeIP); err != nil {
			return nil, err
		}
		transaction = append(transaction, corrosion.Statement{
			SQL: "INSERT INTO workload_endpoints (workload_id, namespace, owner_node_ip, container_ip, state, health, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (namespace, workload_id, owner_node_ip, container_ip) DO UPDATE SET state = excluded.state, health = excluded.health, updated_at = excluded.updated_at, expires_at = excluded.expires_at",
			Params: []any{
				endpoint.workloadID, endpoint.namespace, endpoint.ownerNodeIP, endpoint.containerIP,
				endpoint.state, endpoint.health, endpoint.updatedAtUnixSeconds, endpoint.expiresAtUnixSeconds,
			},
		})
	}
	transaction = append(transaction, corrosion.Statement{
		SQL:    "DELETE FROM workload_endpoints WHERE owner_node_ip = ? AND updated_at < ?",
		Params: []any{ownerNodeIP, now},
	})
	return transaction, nil
}

// withdrawEndpoints removes every row owned by this Node. The caller holds
// the publisher lock.
func withdrawEndpoints(ownerNodeIP string) error {
	owner, ok := host.ParseIPv4(ownerNodeIP)
	if !ok {
		return errors.New("The Node owner address is invalid.")
	}
	return corrosion.PostTransaction(owner.String(), []corrosion.Statement{{
		SQL:    "DELETE FROM workload_endpoints WHERE owner_node_ip = ?",
		Params: []any{owner.String()},
	}})
}

// publishOnce observes local workloads and publishes this Node's endpoint
// snapshot.
func (u *unit) publishOnce() (publishOutcome, error) {
	u.publisher.Lock()
	defer u.publisher.Unlock()
	identity, err := corrosion.ReadIdentity(u.root)
	if err != nil {
		return publishOutcome{}, err
	}
	if identity == nil {
		return publishOutcome{skipped: "this Node is not in a cluster"}, nil
	}
	if !isHost(u.root) {
		return publishOutcome{skipped: "endpoint publishing only runs against the host root"}, nil
	}

	listed, err := host.OutputWithTimeout(exec.Command("podman", "ps", "--all", "--no-trunc", "--format", "json"), host.PodmanQueryTimeout)
	if err != nil {
		return publishOutcome{skipped: "Podman is unavailable"}, nil
	}
	if !listed.Success {
		return publishOutcome{}, errors.New("Podman could not list containers.")
	}
	containers, err := host.ParsePodmanContainers(listed.Stdout)
	if err != nil {
		return publishOutcome{}, err
	}
	u.markDraining(containers)
	var ids []string
	for _, container := range containers {
		if _, ok := publishedWorkloadID(container); ok {
			ids = append(ids, container.GetRuntimeId())
		}
	}
	inspected := map[string]inspectedContainer{}
	if len(ids) > 0 {
		out, err := host.OutputWithTimeout(exec.Command("podman", append([]string{"inspect", "--format", "json"}, ids...)...), host.PodmanQueryTimeout)
		if err != nil {
			return publishOutcome{}, errors.New("Podman is unavailable or did not answer.")
		}
		// A container removed after `ps` makes inspect exit non-zero while
		// still printing the others, so use any parseable output.
		if inspected, err = parsePodmanInspect(out.Stdout); err != nil {
			if !out.Success {
				return publishOutcome{}, errors.New("Podman could not inspect the managed containers.")
			}
			return publishOutcome{}, err
		}
	}

	now := host.UnixSeconds()
	rows := endpointRows(identity, containers, inspected, now)
	transaction, err := publishTransaction(identity.OwnerNodeIP, rows, now)
	if err != nil {
		return publishOutcome{}, err
	}
	if err := corrosion.PostTransaction(identity.OwnerNodeIP, transaction); err != nil {
		return publishOutcome{}, err
	}
	starting := slices.ContainsFunc(rows, func(row workloadEndpoint) bool { return row.health == "starting" })
	return publishOutcome{published: true, endpoints: len(rows), starting: starting}, nil
}

// runPublisher publishes once at start, then every publishInterval (every
// startingPublishInterval while a health check is "starting") and whenever
// node.Discovery fires, until ctx ends. node.Ingress is notified after each
// successful publish, so the ingress renderer follows endpoint changes.
func (u *unit) runPublisher(ctx context.Context) {
	var delay time.Duration
	lastError := ""
	failing := false
	for {
		if ctx.Err() != nil {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-u.node.Discovery.C():
			timer.Stop()
		}
		outcome, err := u.publishOnce()
		delay = nextPublishDelay(outcome, err)
		switch {
		case err != nil:
			if failing && lastError == err.Error() {
				slog.Debug("discovery endpoint publishing still failing", "error", err)
			} else {
				slog.Warn("could not publish discovery endpoints", "error", err)
			}
			lastError, failing = err.Error(), true
		case outcome.published:
			if failing {
				slog.Info("discovery endpoint publishing recovered", "endpoints", outcome.endpoints)
			}
			lastError, failing = "", false
			slog.Debug("published discovery endpoints", "endpoints", outcome.endpoints)
			u.node.Ingress.Notify()
		default:
			lastError, failing = "", false
			slog.Debug("skipped discovery endpoint publishing", "reason", outcome.skipped)
		}
	}
}
