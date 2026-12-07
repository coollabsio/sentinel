package workload

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

type fakeRuntime struct {
	containerList  []*controlv1.ContainerObservation
	actions        []string
	revision       uint64
	now            int64
	deployRestarts uint32
}

func (r *fakeRuntime) add(name, workload, revision, state string, started int64) {
	r.containerList = append(r.containerList, &controlv1.ContainerObservation{
		RuntimeId:       "id-" + name,
		Name:            name,
		Image:           "nginx:alpine",
		State:           state,
		Labels:          map[string]string{"coolify.workload": workload, "coolify.revision": revision},
		StartedAtUnixMs: ptr(started),
		RestartCount:    ptr(uint32(0)),
	})
}

func (r *fakeRuntime) names() []string {
	names := []string{}
	for _, container := range r.containerList {
		names = append(names, container.GetName()+":"+container.GetState())
	}
	return names
}

func (r *fakeRuntime) containers() ([]*controlv1.ContainerObservation, error) {
	list := make([]*controlv1.ContainerObservation, len(r.containerList))
	for i, container := range r.containerList {
		list[i] = proto.Clone(container).(*controlv1.ContainerObservation)
	}
	return list, nil
}

func (r *fakeRuntime) deploy(request *controlv1.WorkloadDeployRequest) (string, error) {
	for _, secret := range request.GetSecrets() {
		if secret.GetValue() == "" {
			panic("a deploy needs the secret values")
		}
	}
	r.actions = append(r.actions, "deploy "+request.GetName())
	labels := map[string]string{}
	for _, label := range request.GetLabels() {
		labels[label.GetKey()] = label.GetValue()
	}
	r.remove(request.GetName())
	r.add(request.GetName(), labels["coolify.workload"], labels["coolify.revision"], "running", r.now)
	r.containerList[len(r.containerList)-1].RestartCount = ptr(r.deployRestarts)
	return "id-" + request.GetName(), nil
}

func (r *fakeRuntime) remove(name string) {
	var kept []*controlv1.ContainerObservation
	for _, container := range r.containerList {
		if container.GetName() != name {
			kept = append(kept, container)
		}
	}
	r.containerList = kept
}

func (r *fakeRuntime) lifecycle(request *controlv1.WorkloadLifecycleRequest) error {
	action := strings.ToLower(strings.TrimPrefix(request.GetAction().String(), "WORKLOAD_LIFECYCLE_ACTION_"))
	r.actions = append(r.actions, action+" "+request.GetName())
	for _, container := range r.containerList {
		if container.GetName() != request.GetName() {
			continue
		}
		switch request.GetAction() {
		case lifecycleStop:
			container.State = "exited"
		case lifecycleStart:
			container.State = "running"
			container.StartedAtUnixMs = ptr(r.now)
		}
	}
	if request.GetAction() == lifecycleRemove {
		r.remove(request.GetName())
	}
	return nil
}

func (r *fakeRuntime) networkRevision() uint64 { return r.revision }

func (r *fakeRuntime) localPorts([]control.LocalPort) error { return nil }

func setEntry(workload, revision, name, replaces string) *controlv1.WorkloadSetEntry {
	return &controlv1.WorkloadSetEntry{
		WorkloadId:        workload,
		RevisionId:        revision,
		ConfigurationHash: "config",
		DesiredState:      desiredRunning,
		Deploy: &controlv1.WorkloadDeployRequest{
			Name:          name,
			Image:         "nginx:alpine",
			RestartPolicy: "unless-stopped",
			Labels: []*controlv1.WorkloadLabel{
				workloadLabel("coolify.workload", workload),
				workloadLabel("coolify.revision", revision),
			},
			Secrets:          []*controlv1.WorkloadSecret{{Key: "token", Value: "secret-value"}},
			RegistryUsername: "user",
			RegistryPassword: "registry-secret",
		},
		Replaces:    replaces,
		OperationId: "operation-" + revision,
		EntryHash:   "hash-" + revision,
	}
}

func setChange(generation uint64, full bool, puts ...*controlv1.WorkloadSetEntry) *controlv1.WorkloadReconcileRequest {
	var hashes [][2]string
	for _, put := range puts {
		hashes = append(hashes, [2]string{put.GetWorkloadId(), put.GetEntryHash()})
	}
	return &controlv1.WorkloadReconcileRequest{Generation: generation, SetHash: setHash(hashes), Full: full, Puts: puts}
}

func statusOf(t *testing.T, set *workloadSet, workload string) *controlv1.WorkloadStatus {
	t.Helper()
	for _, stored := range set.snapshot().entries {
		if stored.GetEntry().GetWorkloadId() == workload && stored.GetStatus() != nil {
			return stored.GetStatus()
		}
	}
	t.Fatalf("no status of %s", workload)
	return nil
}

func mustApply(t *testing.T, set *workloadSet, change *controlv1.WorkloadReconcileRequest) *controlv1.WorkloadReconcileResult {
	t.Helper()
	result, err := set.apply(change)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// later is a time after the entries that a test puts.
func later() int64 { return host.NowMillis() + 5_000 }

func TestStoresTheSetWithoutSecretValuesAndChecksTheGeneration(t *testing.T) {
	root := t.TempDir()
	set := openWorkloadSet(root)
	result := mustApply(t, set, setChange(3, true, setEntry("w1", "r1", "coolify-w1", "")))
	if !result.GetAccepted() {
		t.Fatal("the first change is accepted")
	}
	path := filepath.Join(root, "var/lib/coolify/workloads/desired-set.pb")
	stored := readFile(t, path)
	if strings.Contains(stored, "secret-value") || strings.Contains(stored, "registry-secret") {
		t.Fatal("the stored set has secret values")
	}
	assertEqual(t, modeOf(t, path), os.FileMode(0o600))

	// An older generation changes nothing.
	older := mustApply(t, set, setChange(2, true, setEntry("w1", "r0", "coolify-w1", "")))
	if older.GetAccepted() || older.GetGeneration() != 3 {
		t.Fatal(older)
	}
	// The same generation with the same hash confirms the set.
	confirm := setChange(3, false)
	confirm.SetHash = result.GetSetHash()
	if !mustApply(t, set, confirm).GetAccepted() {
		t.Fatal("the confirmation is accepted")
	}
	// A change whose hash differs is applied, but Coolify must send the full set.
	lost := setChange(4, false, setEntry("w2", "r2", "coolify-w2", ""))
	lost.SetHash = strings.Repeat("0", 64)
	if mustApply(t, set, lost).GetAccepted() {
		t.Fatal("a change with another hash is not accepted")
	}

	// After a restart, the deploy values are gone: the reported hash differs.
	reopened := openWorkloadSet(root)
	generation, hash := reopened.ReportedState()
	assertEqual(t, generation, uint64(4))
	if _, current := set.ReportedState(); hash == current {
		t.Fatal("the reopened set reports the same hash")
	}
}

func TestStoresTheRuntimeOptionsV2AndConvergesAChangeAgain(t *testing.T) {
	now := later()
	root := t.TempDir()
	set := openWorkloadSet(root)
	withOptions := func(revision, somaxconn string) *controlv1.WorkloadSetEntry {
		put := setEntry("w1", revision, "coolify-w1", "")
		put.EntryHash = fmt.Sprintf("hash-%s-%s", revision, somaxconn)
		deploy := put.Deploy
		deploy.UserLabels = []*controlv1.WorkloadLabel{workloadLabel("com.example/app", "web")}
		deploy.Init = true
		deploy.ReadOnly = true
		deploy.PidsLimit = ptr(int64(512))
		deploy.Hostname = "web"
		deploy.Entrypoint = []string{"tini", "--"}
		deploy.ExtraHosts = []*controlv1.WorkloadHost{extraHost("db", "192.0.2.1")}
		deploy.CapAdd = []string{"NET_ADMIN"}
		deploy.CapDrop = []string{"ALL"}
		deploy.NoNewPrivileges = true
		deploy.Sysctls = []*controlv1.WorkloadSysctl{sysctl("net.core.somaxconn", somaxconn)}
		return put
	}
	first := mustApply(t, set, setChange(1, true, withOptions("r1", "1024")))
	if !first.GetAccepted() {
		t.Fatal("the first change is accepted")
	}
	runtime := &fakeRuntime{now: now}
	convergeOnce(set, runtime, &holds{}, now)
	assertEqual(t, runtime.actions, []string{"deploy coolify-w1"})

	// The stored entry keeps every field, also after a restart.
	stored := openWorkloadSet(root).snapshot().entries[0].GetEntry().GetDeploy()
	sent := withOptions("r1", "1024").GetDeploy()
	for _, secret := range sent.Secrets {
		secret.Value = ""
	}
	sent.RegistryUsername, sent.RegistryPassword = "", ""
	if !proto.Equal(stored, sent) {
		t.Fatalf("stored %v\nsent %v", stored, sent)
	}

	// A changed option is a new revision with a new entry hash: the set hash
	// changes and the container is deployed again.
	second := mustApply(t, set, setChange(2, true, withOptions("r2", "4096")))
	if !second.GetAccepted() || first.GetSetHash() == second.GetSetHash() {
		t.Fatal(second)
	}
	convergeOnce(set, runtime, &holds{}, now+1_000)
	assertEqual(t, runtime.actions, []string{"deploy coolify-w1", "deploy coolify-w1"})
	assertEqual(t, set.snapshot().entries[0].GetEntry().GetDeploy().GetSysctls()[0].GetValue(), "4096")
}

func TestAnOlderStoredEntryWithoutTheNewFieldsStillParses(t *testing.T) {
	encoded, err := proto.Marshal(setEntry("w1", "r1", "coolify-w1", ""))
	if err != nil {
		t.Fatal(err)
	}
	decoded := &controlv1.WorkloadSetEntry{}
	if err := proto.Unmarshal(encoded, decoded); err != nil {
		t.Fatal(err)
	}
	deploy := decoded.GetDeploy()
	if len(deploy.GetCdiDevices()) != 0 || len(deploy.GetCapAdd()) != 0 || deploy.PidsLimit != nil || deploy.GetInit() {
		t.Fatal(deploy)
	}
}

func TestDeploysOnlyAfterCoolifyConfirmedTheGeneration(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	mustApply(t, set, setChange(1, true, setEntry("w1", "r1", "coolify-w1", "")))
	set.ConnectionChanged()
	runtime := &fakeRuntime{now: now}
	convergeOnce(set, runtime, &holds{}, now)
	if len(runtime.actions) != 0 {
		t.Fatal(runtime.actions)
	}
	assertEqual(t, statusOf(t, set, "w1").GetStatus(), statusProgressing)

	confirm := setChange(1, false)
	_, confirm.SetHash = set.ReportedState()
	if !mustApply(t, set, confirm).GetAccepted() {
		t.Fatal("the confirmation is accepted")
	}
	convergeOnce(set, runtime, &holds{}, now)
	assertEqual(t, runtime.actions, []string{"deploy coolify-w1"})
}

func TestARollingDeployRemovesTheOldContainerAfterTheNewOneIsHealthy(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	runtime := &fakeRuntime{now: now}
	runtime.add("coolify-w1", "w1", "r1", "running", now-600_000)
	mustApply(t, set, setChange(1, true, setEntry("w1", "r2", "coolify-w1-blue", "coolify-w1")))
	if !convergeOnce(set, runtime, &holds{}, now) {
		t.Fatal("the deploy is in progress")
	}
	assertEqual(t, runtime.actions, []string{"deploy coolify-w1-blue"})
	// Not settled yet: both run.
	if !convergeOnce(set, runtime, &holds{}, now+5_000) {
		t.Fatal("the new container is not settled yet")
	}
	assertEqual(t, len(runtime.names()), 2)
	if convergeOnce(set, runtime, &holds{}, now+settleMillis) {
		t.Fatal("the deploy is done")
	}
	assertEqual(t, runtime.names(), []string{"coolify-w1-blue:running"})
	assertEqual(t, statusOf(t, set, "w1").GetStatus(), statusHealthy)
	if len(set.Unreported()) == 0 {
		t.Fatal("the status is queued for Flux")
	}
}

func TestACrashLoopingRevisionFailsAndTheOldContainerKeepsRunning(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	runtime := &fakeRuntime{now: now, deployRestarts: 1}
	runtime.add("coolify-w1", "w1", "r1", "running", now-600_000)
	mustApply(t, set, setChange(1, true, setEntry("w1", "r2", "coolify-w1-blue", "coolify-w1")))
	convergeOnce(set, runtime, &holds{}, now)
	convergeOnce(set, runtime, &holds{}, now+2_000)
	status := statusOf(t, set, "w1")
	assertEqual(t, status.GetStatus(), statusFailed)
	if !strings.Contains(status.GetReason(), "The previous version keeps running.") {
		t.Fatal(status.GetReason())
	}
	assertEqual(t, runtime.names(), []string{"coolify-w1:running"})
	// Not retried while the old container runs, also after the backoff.
	convergeOnce(set, runtime, &holds{}, now+failedRetryMillis*2)
	assertEqual(t, runtime.actions, []string{"deploy coolify-w1-blue", "remove coolify-w1-blue"})
}

func TestWaitsForTheNetworkRevisionOfTheEntry(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	waiting := setEntry("w1", "r1", "coolify-w1", "")
	waiting.NetworkRevision = 8
	mustApply(t, set, setChange(1, true, waiting))
	runtime := &fakeRuntime{revision: 7}
	if !convergeOnce(set, runtime, &holds{}, now) {
		t.Fatal("the entry waits")
	}
	if len(runtime.actions) != 0 {
		t.Fatal(runtime.actions)
	}
	if reason := statusOf(t, set, "w1").GetReason(); !strings.Contains(reason, "network revision 8") {
		t.Fatal(reason)
	}
}

func TestStartsAStoppedContainerOfTheSetWithoutAConnectionWithABackoff(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	runtime := &fakeRuntime{now: now}
	runtime.add("coolify-w1", "w1", "r1", "running", now-600_000)
	mustApply(t, set, setChange(1, true, setEntry("w1", "r1", "coolify-w1", "")))
	// The running container is older than the entry: adopted.
	convergeOnce(set, runtime, &holds{}, now)
	assertEqual(t, statusOf(t, set, "w1").GetStatus(), statusHealthy)

	set.ConnectionChanged()
	runtime.containerList[0].State = "exited"
	convergeOnce(set, runtime, &holds{}, now+1_000)
	assertEqual(t, runtime.actions, []string{"start coolify-w1"})
	if !statusOf(t, set, "w1").GetAutonomous() {
		t.Fatal("Sentinel started it alone")
	}
	runtime.containerList[0].State = "exited"
	convergeOnce(set, runtime, &holds{}, now+2_000)
	assertEqual(t, len(runtime.actions), 1, "the backoff waits")
	status := statusOf(t, set, "w1")
	assertEqual(t, status.GetStatus(), statusStopped)
	if !status.GetAutonomous() {
		t.Fatal("the stopped status is Sentinel's own")
	}
	convergeOnce(set, runtime, &holds{}, now+1_000+startBackoffInitialMillis*2)
	assertEqual(t, len(runtime.actions), 2)
}

func TestRemovesTheContainersOfARemovedWorkloadAndReportsIt(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	runtime := &fakeRuntime{}
	runtime.add("coolify-w1", "w1", "r1", "running", now-600_000)
	mustApply(t, set, setChange(1, true, setEntry("w1", "r1", "coolify-w1", "")))
	mustApply(t, set, setChange(2, true))
	convergeOnce(set, runtime, &holds{}, now)
	if len(runtime.names()) != 0 {
		t.Fatal(runtime.names())
	}
	removed := set.Unreported()
	assertEqual(t, len(removed), 1)
	assertEqual(t, removed[0].GetStatus(), controlv1.WorkloadStatusValue_WORKLOAD_STATUS_VALUE_REMOVED)
	set.Acknowledge(removed[0].GetEventId())
	if len(set.Unreported()) != 0 {
		t.Fatal("the acknowledged status is not sent again")
	}
}

func TestTheCommandExecutorAppliesADesiredSetChange(t *testing.T) {
	node := controltest.NewNode(t)
	u := newUnit(node)
	executor := controltest.NewExecutor(t, node, u.features().Handlers...)
	command := controltest.Command("reconcile-1", protocol.CapabilityWorkloadReconcile)
	command.CreatedAtUnixMs = 1
	command.Payload = &controlv1.Command_WorkloadReconcile{WorkloadReconcile: setChange(1, true, setEntry("w1", "r1", "coolify-w1", ""))}
	execution := executor.Execute(command, true)
	if !execution.Accepted {
		t.Fatal(execution.Result)
	}
	result := execution.Result.GetWorkloadReconcile()
	if !result.GetAccepted() || result.GetGeneration() != 1 {
		t.Fatal(execution.Result)
	}
	generation, _ := u.set.ReportedState()
	assertEqual(t, generation, uint64(1))
}

func TestDoesNotStartAContainerThatABackupHolds(t *testing.T) {
	now := later()
	set := openWorkloadSet(t.TempDir())
	runtime := &fakeRuntime{}
	runtime.add("coolify-held", "held", "r1", "running", now-600_000)
	mustApply(t, set, setChange(1, true, setEntry("held", "r1", "coolify-held", "")))
	var held holds
	convergeOnce(set, runtime, &held, now)
	runtime.containerList[0].State = "exited"
	release := held.hold("coolify-held")
	if !convergeOnce(set, runtime, &held, now+1_000) {
		t.Fatal("a held entry keeps the converger busy")
	}
	if len(runtime.actions) != 0 {
		t.Fatal(runtime.actions)
	}
	release()
	convergeOnce(set, runtime, &held, now+2_000)
	assertEqual(t, runtime.actions, []string{"start coolify-held"})
}

func TestHealthWaitCoversTheStartPeriodAndEveryRetry(t *testing.T) {
	deploy := setEntry("w1", "r1", "coolify-w1", "").GetDeploy()
	assertEqual(t, healthWaitMillis(deploy), maxHealthWaitMillis)
	deploy.HealthCheck = &controlv1.WorkloadHealthCheck{Command: "true", IntervalSeconds: 5, TimeoutSeconds: 5, Retries: 3, StartPeriodSeconds: 10}
	assertEqual(t, healthWaitMillis(deploy), int64(70_000))
}
