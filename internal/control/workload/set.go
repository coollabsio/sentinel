package workload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The desired set of the workloads of this Node (decision 0026 of Coolify).
//
// Coolify sends one change for each workload, or the full set, through
// workload.reconcile.v1. The set is stored at
// /var/lib/coolify/workloads/desired-set.pb (0600) without secret values and
// registry logins: those stay in memory for the deploy of the change that
// carried them. The converger converges the containers to the set and
// records the status of each workload here.
const (
	setFile           = "var/lib/coolify/workloads/desired-set.pb"
	maxSetEntries     = 1_000
	maxPublishedPorts = 100
)

const (
	desiredRunning = controlv1.WorkloadDesiredState_WORKLOAD_DESIRED_STATE_RUNNING
	desiredStopped = controlv1.WorkloadDesiredState_WORKLOAD_DESIRED_STATE_STOPPED
)

// workloadSet is the desired set, shared by the command lanes, the
// connection, and the converger.
type workloadSet struct {
	// root is the host root whose CDI specs a deploy of the set may use.
	root          string
	changed       *control.Trigger
	statusChanged *control.Trigger

	mu     sync.Mutex
	path   string
	stored *controlv1.StoredWorkloadSet
	// payloads are the deploys of the received changes with their secret
	// values and registry logins. Never on disk.
	payloads map[string]*controlv1.WorkloadDeployRequest
	// confirmed is true when Coolify confirmed the stored generation on the
	// current connection.
	confirmed bool
	sequence  uint64
}

// setSnapshot is a copy of the stored entries and of the deploys in memory.
type setSnapshot struct {
	confirmed bool
	entries   []*controlv1.StoredWorkloadEntry
	payloads  map[string]*controlv1.WorkloadDeployRequest
	removing  []string
}

// setHash is the SHA-256 (hex) of the lines `<workload_id> <entry_hash>\n`,
// sorted by workload ID. Coolify computes the same hash. A workload ID that
// repeats counts once, with its last entry hash.
func setHash(entries [][2]string) string {
	byID := make(map[string]string, len(entries))
	for _, entry := range entries {
		byID[entry[0]] = entry[1]
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	digest := sha256.New()
	for _, id := range ids {
		digest.Write([]byte(id + " " + byID[id] + "\n"))
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func validSetID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// storedDeploy is the deploy as it is stored: without secret values and the
// registry login.
func storedDeploy(deploy *controlv1.WorkloadDeployRequest) *controlv1.WorkloadDeployRequest {
	stored := proto.Clone(deploy).(*controlv1.WorkloadDeployRequest)
	for _, secret := range stored.Secrets {
		secret.Value = ""
	}
	stored.RegistryUsername = ""
	stored.RegistryPassword = ""
	return stored
}

func validateEntry(root string, entry *controlv1.WorkloadSetEntry) error {
	deploy := entry.GetDeploy()
	if deploy == nil {
		return errors.New("A desired set entry has no container.")
	}
	desired := entry.GetDesiredState()
	if !validSetID(entry.GetWorkloadId()) ||
		!validSetID(entry.GetRevisionId()) ||
		entry.GetOperationId() != "" && !validSetID(entry.GetOperationId()) ||
		entry.GetEntryHash() == "" || len(entry.GetEntryHash()) > 128 ||
		!protocol.ValidContainerName(deploy.GetName()) ||
		entry.GetReplaces() != "" && (!protocol.ValidContainerName(entry.GetReplaces()) || entry.GetReplaces() == deploy.GetName()) ||
		desired != desiredRunning && desired != desiredStopped ||
		entry.StopTimeoutSeconds != nil && (entry.GetStopTimeoutSeconds() < 1 || entry.GetStopTimeoutSeconds() > 600) {
		return fmt.Errorf("The desired set entry of workload %s is invalid.", entry.GetWorkloadId())
	}
	// The labels tie each container to its entry; the converger finds the
	// containers of a workload by them.
	label := func(key string) (string, bool) {
		for _, label := range deploy.GetLabels() {
			if label.GetKey() == key {
				return label.GetValue(), true
			}
		}
		return "", false
	}
	if value, ok := label("coolify.workload"); !ok || value != entry.GetWorkloadId() {
		return fmt.Errorf("The container of workload %s needs its workload and revision labels.", entry.GetWorkloadId())
	}
	if value, ok := label("coolify.revision"); !ok || value != entry.GetRevisionId() {
		return fmt.Errorf("The container of workload %s needs its workload and revision labels.", entry.GetWorkloadId())
	}
	if err := validatePublishedPorts(entry, deploy); err != nil {
		return err
	}
	_, err := podmanDeployArgs(root, deploy)
	return err
}

// validatePublishedPorts checks the local rules of an entry (decision 0037
// of Coolify). The container address of the deploy, and of replaces, must
// be in the workload network, because the rule translates to it.
func validatePublishedPorts(entry *controlv1.WorkloadSetEntry, deploy *controlv1.WorkloadDeployRequest) error {
	if len(entry.GetPublishedPorts()) == 0 && entry.GetReplacesContainerIp() == "" {
		return nil
	}
	inNetwork := func(ip string) bool {
		_, ok := host.ParseIPv4(ip)
		return ok && host.IPv4InCIDR(ip, deploy.GetNetworkSubnet())
	}
	valid := len(entry.GetPublishedPorts()) <= maxPublishedPorts &&
		inNetwork(deploy.GetContainerIp()) &&
		(entry.GetReplacesContainerIp() == "" || entry.GetReplaces() != "" && inNetwork(entry.GetReplacesContainerIp()))
	type portKey struct {
		protocol string
		port     uint32
	}
	seen := map[portKey]bool{}
	for _, port := range entry.GetPublishedPorts() {
		if !valid {
			break
		}
		key := portKey{port.GetProtocol(), port.GetHostPort()}
		valid = (port.GetProtocol() == "tcp" || port.GetProtocol() == "udp") &&
			port.GetHostPort() >= 1 && port.GetHostPort() <= 65_535 &&
			port.GetContainerPort() >= 1 && port.GetContainerPort() <= 65_535 &&
			len(port.GetSourceCidrs()) <= 64 &&
			!slices.ContainsFunc(port.GetSourceCidrs(), func(cidr string) bool { _, ok := host.IPv4Network(cidr); return !ok }) &&
			!seen[key]
		seen[key] = true
	}
	if !valid {
		return fmt.Errorf("The published ports of workload %s are invalid.", entry.GetWorkloadId())
	}
	return nil
}

func validateReconcile(root string, request *controlv1.WorkloadReconcileRequest) error {
	if request.GetGeneration() == 0 || len(request.GetSetHash()) != 64 ||
		len(request.GetPuts())+len(request.GetRemoves())+len(request.GetReleases()) > maxSetEntries {
		return errors.New("The desired set change is invalid.")
	}
	seen := map[string]bool{}
	for _, entry := range request.GetPuts() {
		if err := validateEntry(root, entry); err != nil {
			return err
		}
		if seen[entry.GetWorkloadId()] {
			return errors.New("A workload is two times in the desired set change.")
		}
		seen[entry.GetWorkloadId()] = true
	}
	for _, id := range slices.Concat(request.GetRemoves(), request.GetReleases()) {
		if !validSetID(id) || seen[id] {
			return errors.New("A removed workload ID is invalid.")
		}
		seen[id] = true
	}
	names := map[string]bool{}
	for _, entry := range request.GetPuts() {
		name := entry.GetDeploy().GetName()
		if names[name] {
			return errors.New("Two workloads of the desired set use the same container.")
		}
		names[name] = true
	}
	return nil
}

func openWorkloadSet(root string) *workloadSet {
	path := filepath.Join(root, setFile)
	stored := &controlv1.StoredWorkloadSet{}
	if data, err := os.ReadFile(path); err != nil || proto.Unmarshal(data, stored) != nil {
		stored = &controlv1.StoredWorkloadSet{}
	}
	return &workloadSet{
		root:          root,
		changed:       control.NewTrigger(),
		statusChanged: control.NewTrigger(),
		path:          path,
		stored:        stored,
		payloads:      map[string]*controlv1.WorkloadDeployRequest{},
	}
}

// StatusChanged receives after a status changed.
func (s *workloadSet) StatusChanged() <-chan struct{} { return s.statusChanged.C() }

// ReportedState is the generation and the hash for Hello and Heartbeat. An
// entry whose deploy needs a value that is not in memory (a secret, the
// registry login) counts with an empty entry hash, so Coolify sees a
// difference and sends the full set again.
func (s *workloadSet) ReportedState() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stored.GetGeneration() == 0 {
		return 0, ""
	}
	missing := map[string]bool{}
	for _, stored := range s.stored.GetEntries() {
		if needsPayload(stored, s.payloads) {
			missing[stored.GetEntry().GetWorkloadId()] = true
		}
	}
	var entries [][2]string
	for _, stored := range s.stored.GetEntries() {
		entry := stored.GetEntry()
		if entry == nil {
			continue
		}
		hash := entry.GetEntryHash()
		if missing[entry.GetWorkloadId()] {
			hash = ""
		}
		entries = append(entries, [2]string{entry.GetWorkloadId(), hash})
	}
	return s.stored.GetGeneration(), setHash(entries)
}

// ConnectionChanged makes a new connection get the generation from Coolify
// again before Sentinel deploys or removes anything.
func (s *workloadSet) ConnectionChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.confirmed = false
}

func (s *workloadSet) apply(request *controlv1.WorkloadReconcileRequest) (*controlv1.WorkloadReconcileResult, error) {
	if err := validateReconcile(s.root, request); err != nil {
		return nil, err
	}
	request = proto.Clone(request).(*controlv1.WorkloadReconcileRequest)
	s.mu.Lock()
	defer s.mu.Unlock()
	var accepted bool
	switch {
	case request.GetGeneration() < s.stored.GetGeneration():
	case request.GetGeneration() == s.stored.GetGeneration():
		// The same generation only confirms the set.
		accepted = len(request.GetPuts()) == 0 && len(request.GetRemoves()) == 0 &&
			len(request.GetReleases()) == 0 && request.GetSetHash() == s.stored.GetSetHash()
	default:
		var err error
		if accepted, err = s.replace(request); err != nil {
			return nil, err
		}
	}
	if accepted {
		s.confirmed = true
		s.changed.Notify()
	}
	result := &controlv1.WorkloadReconcileResult{
		Generation: s.stored.GetGeneration(),
		SetHash:    s.stored.GetSetHash(),
		Accepted:   accepted,
	}
	for _, stored := range s.stored.GetEntries() {
		if stored.GetStatus() != nil {
			result.Statuses = append(result.Statuses, proto.Clone(stored.GetStatus()).(*controlv1.WorkloadStatus))
		}
	}
	return result, nil
}

func (s *workloadSet) snapshot() setSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := make([]*controlv1.StoredWorkloadEntry, len(s.stored.GetEntries()))
	for i, stored := range s.stored.GetEntries() {
		entries[i] = proto.Clone(stored).(*controlv1.StoredWorkloadEntry)
	}
	payloads := make(map[string]*controlv1.WorkloadDeployRequest, len(s.payloads))
	for id, deploy := range s.payloads {
		payloads[id] = deploy
	}
	return setSnapshot{
		confirmed: s.confirmed,
		entries:   entries,
		payloads:  payloads,
		removing:  slices.Clone(s.stored.GetRemoving()),
	}
}

// updateEntry changes the stored state of one entry when it still has the
// same revision and container. It returns false for an entry that changed
// in between.
func (s *workloadSet) updateEntry(workloadID, revisionID, name string, update func(*controlv1.StoredWorkloadEntry)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stored := range s.stored.GetEntries() {
		entry := stored.GetEntry()
		if entry != nil && entry.GetWorkloadId() == workloadID && entry.GetRevisionId() == revisionID &&
			entry.GetDeploy() != nil && entry.GetDeploy().GetName() == name {
			update(stored)
			s.persist()
			return true
		}
	}
	return false
}

// setStatus records a new status of an entry and queues its event. A status
// that equals the current one (with the same reason) is not sent again.
func (s *workloadSet) setStatus(entry *controlv1.WorkloadSetEntry, status controlv1.WorkloadStatusValue, reason, runtimeID string, autonomous bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	generation := s.stored.GetGeneration()
	s.sequence++
	var stored *controlv1.StoredWorkloadEntry
	for _, candidate := range s.stored.GetEntries() {
		if e := candidate.GetEntry(); e != nil && e.GetWorkloadId() == entry.GetWorkloadId() && e.GetRevisionId() == entry.GetRevisionId() {
			stored = candidate
			break
		}
	}
	if stored == nil {
		return
	}
	if current := stored.GetStatus(); current != nil && current.GetStatus() == status &&
		current.GetReason() == reason && current.GetOperationId() == entry.GetOperationId() {
		return
	}
	now := host.NowMillis()
	stored.Status = &controlv1.WorkloadStatus{
		EventId:          fmt.Sprintf("workload-%s-%d-%d", entry.GetWorkloadId(), now, s.sequence),
		WorkloadId:       entry.GetWorkloadId(),
		RevisionId:       entry.GetRevisionId(),
		OperationId:      entry.GetOperationId(),
		Status:           status,
		Reason:           host.TruncateChars(reason, 2_000),
		Generation:       generation,
		ObservedAtUnixMs: now,
		ContainerName:    entry.GetDeploy().GetName(),
		RuntimeId:        runtimeID,
		Autonomous:       autonomous,
	}
	stored.Unreported = true
	s.persist()
	s.statusChanged.Notify()
}

// finishRemoval forgets a workload that Coolify removed from the set, after
// its containers are gone, and queues its removed status.
func (s *workloadSet) finishRemoval(workloadID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stored.Removing = slices.DeleteFunc(s.stored.Removing, func(id string) bool { return id == workloadID })
	s.sequence++
	now := host.NowMillis()
	status := &controlv1.WorkloadStatus{
		EventId:          fmt.Sprintf("workload-%s-%d-%d", workloadID, now, s.sequence),
		WorkloadId:       workloadID,
		Status:           controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_REMOVED,
		Generation:       s.stored.GetGeneration(),
		ObservedAtUnixMs: now,
	}
	s.stored.RemovedStatuses = slices.DeleteFunc(s.stored.RemovedStatuses, func(stored *controlv1.WorkloadStatus) bool {
		return stored.GetWorkloadId() == workloadID
	})
	s.stored.RemovedStatuses = append(s.stored.RemovedStatuses, status)
	s.persist()
	s.statusChanged.Notify()
}

// Unreported are the statuses that Coolify did not acknowledge yet.
func (s *workloadSet) Unreported() []*controlv1.WorkloadStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	var statuses []*controlv1.WorkloadStatus
	for _, stored := range s.stored.GetEntries() {
		if stored.GetUnreported() && stored.GetStatus() != nil {
			statuses = append(statuses, proto.Clone(stored.GetStatus()).(*controlv1.WorkloadStatus))
		}
	}
	for _, status := range s.stored.GetRemovedStatuses() {
		statuses = append(statuses, proto.Clone(status).(*controlv1.WorkloadStatus))
	}
	return statuses
}

func (s *workloadSet) Acknowledge(eventID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, stored := range s.stored.GetEntries() {
		if stored.GetUnreported() && stored.GetStatus() != nil && stored.GetStatus().GetEventId() == eventID {
			stored.Unreported = false
			changed = true
		}
	}
	removed := len(s.stored.RemovedStatuses)
	s.stored.RemovedStatuses = slices.DeleteFunc(s.stored.RemovedStatuses, func(status *controlv1.WorkloadStatus) bool {
		return status.GetEventId() == eventID
	})
	if changed || removed != len(s.stored.RemovedStatuses) {
		s.persist()
	}
}

// images are the images of the stored set. The image cleanup keeps them
// (decision 0027 of Coolify).
func (s *workloadSet) images() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var images []string
	for _, stored := range s.stored.GetEntries() {
		if deploy := stored.GetEntry().GetDeploy(); deploy != nil {
			images = append(images, deploy.GetImage())
		}
	}
	return images
}

// needsPayload reports an entry that must start a new container, but whose
// deploy is not in memory. The stored deploy has no secret values and no
// registry login, so Sentinel waits for Coolify to send the entry again.
func needsPayload(stored *controlv1.StoredWorkloadEntry, payloads map[string]*controlv1.WorkloadDeployRequest) bool {
	entry := stored.GetEntry()
	if entry == nil || stored.GetApplied() || stored.GetFailed() || entry.GetDesiredState() != desiredRunning {
		return false
	}
	_, ok := payloads[entry.GetWorkloadId()]
	return !ok
}

// replace applies a change with a newer generation. It reports whether the
// set hash after the change is the hash that Coolify computed.
func (s *workloadSet) replace(request *controlv1.WorkloadReconcileRequest) (bool, error) {
	entries := map[string]*controlv1.StoredWorkloadEntry{}
	for _, stored := range s.stored.GetEntries() {
		if entry := stored.GetEntry(); entry != nil {
			entries[entry.GetWorkloadId()] = stored
		}
	}
	removing := s.stored.Removing
	putIDs := map[string]bool{}
	for _, entry := range request.GetPuts() {
		putIDs[entry.GetWorkloadId()] = true
	}
	removed := slices.Clone(request.GetRemoves())
	if request.GetFull() {
		for _, id := range sortedKeys(entries) {
			if !putIDs[id] && !slices.Contains(request.GetReleases(), id) {
				removed = append(removed, id)
			}
		}
	}
	for _, id := range request.GetReleases() {
		delete(entries, id)
		delete(s.payloads, id)
	}
	for _, id := range removed {
		delete(entries, id)
		delete(s.payloads, id)
		if !slices.Contains(removing, id) {
			removing = append(removing, id)
		}
	}
	for _, entry := range request.GetPuts() {
		deploy := entry.GetDeploy()
		if deploy == nil {
			continue
		}
		id := entry.GetWorkloadId()
		removing = slices.DeleteFunc(removing, func(other string) bool { return other == id })
		previous := entries[id]
		delete(entries, id)
		sameContainer := previous.GetEntry() != nil &&
			previous.GetEntry().GetRevisionId() == entry.GetRevisionId() &&
			previous.GetEntry().GetDeploy() != nil &&
			previous.GetEntry().GetDeploy().GetName() == deploy.GetName()
		entry.Deploy = storedDeploy(deploy)
		s.payloads[id] = deploy
		now := host.NowMillis()
		if sameContainer {
			// The same container with a new desired state or operation: keep
			// what Sentinel knows about it.
			operationChanged := previous.GetEntry().GetOperationId() != entry.GetOperationId()
			started := previous.GetEntry().GetDesiredState() != entry.GetDesiredState() && entry.GetDesiredState() == desiredRunning
			if operationChanged {
				// A new operation of the same revision tries it again.
				previous.Failed = false
				previous.StartAttempts = 0
				if entry.GetRedeploy() && entry.GetDesiredState() == desiredRunning {
					previous.RedeployPending = true
					previous.Applied = false
					previous.PutAtUnixMs = now
				}
			}
			if started {
				previous.StartRequested = true
				previous.StartAttempts = 0
			}
			previous.Entry = entry
			entries[id] = previous
		} else {
			entries[id] = &controlv1.StoredWorkloadEntry{Entry: entry, PutAtUnixMs: now}
		}
	}
	s.stored.Entries = make([]*controlv1.StoredWorkloadEntry, 0, len(entries))
	var hashes [][2]string
	for _, id := range sortedKeys(entries) {
		s.stored.Entries = append(s.stored.Entries, entries[id])
		hashes = append(hashes, [2]string{id, entries[id].GetEntry().GetEntryHash()})
	}
	s.stored.Removing = removing
	s.stored.Generation = request.GetGeneration()
	s.stored.SetHash = setHash(hashes)
	if err := s.persistOrErr(); err != nil {
		return false, err
	}
	return s.stored.GetSetHash() == request.GetSetHash(), nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (s *workloadSet) persistOrErr() error {
	encoded, err := proto.Marshal(s.stored)
	if err != nil {
		return err
	}
	return host.AtomicWrite(s.path, encoded, 0o600)
}

func (s *workloadSet) persist() {
	if err := s.persistOrErr(); err != nil {
		slog.Warn("could not store the desired workload set", "error", err)
	}
}
