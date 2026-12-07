package control_test

import (
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/store"
)

func ping(id, nonce string) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilitySystemPing)
	cmd.Payload = &controlv1.Command_SystemPing{SystemPing: &controlv1.SystemPingRequest{Nonce: nonce}}
	return cmd
}

func newExecutor(t *testing.T) *control.Executor {
	return controltest.NewExecutor(t, controltest.NewNode(t))
}

func executorWithJournal(t *testing.T, journal *store.CommandJournal) *control.Executor {
	node := controltest.NewNode(t)
	control.NewAgent(node, journal, control.Features{})
	return node.Commands
}

func TestExecutesAndDeduplicatesSystemPingCommands(t *testing.T) {
	executor := newExecutor(t)
	command := ping("command-1", "nonce-1")
	command.CreatedAtUnixMs = 1
	first := executor.Execute(command, true)
	second := executor.Execute(command, true)

	if !first.Accepted {
		t.Fatal("the ping was not accepted")
	}
	if !proto.Equal(first.Result, second.Result) {
		t.Fatalf("the replay differs:\n%v\n%v", first.Result, second.Result)
	}
	result := first.Result.GetSystemPing()
	if result.GetNonce() != "nonce-1" || result.GetSentinelVersion() != "dev" {
		t.Fatalf("ping result = %v", result)
	}
}

func TestExecutesSystemInfoCommands(t *testing.T) {
	cmd := controltest.Command("system-info-1", protocol.CapabilitySystemInfo)
	cmd.Payload = &controlv1.Command_SystemInfo{SystemInfo: &controlv1.SystemInfoRequest{}}
	execution := newExecutor(t).Execute(cmd, true)

	if !execution.Accepted {
		t.Fatal("system.info was not accepted")
	}
	info := execution.Result.GetSystemInfo()
	if info.GetSentinelVersion() != "dev" ||
		info.CpuCount == nil || *info.CpuCount == 0 ||
		info.MemoryBytes == nil || *info.MemoryBytes == 0 ||
		info.CpuUsagePercent == nil || *info.CpuUsagePercent < 0 || *info.CpuUsagePercent > 100 ||
		info.MemoryUsedBytes == nil || info.MemoryAvailableBytes == nil ||
		info.LoadAverageOne == nil || *info.LoadAverageOne < 0 {
		t.Fatalf("system info = %v", info)
	}
}

func TestSystemInfoPrefersPodmanWhenADockerCompatibilityCommandIsAlsoPresent(t *testing.T) {
	if host.ContainerRuntimes != [2]string{"podman", "docker"} {
		t.Fatalf("runtimes = %v", host.ContainerRuntimes)
	}
}

func TestRejectsACommandTypeAndPayloadMismatch(t *testing.T) {
	cmd := controltest.Command("mismatch-1", protocol.CapabilitySystemPing)
	cmd.Payload = &controlv1.Command_SystemInfo{SystemInfo: &controlv1.SystemInfoRequest{}}
	if newExecutor(t).Execute(cmd, true).Accepted {
		t.Fatal("a ping with a system.info payload was accepted")
	}
}

func TestRejectsExpiredSystemPingCommands(t *testing.T) {
	result := newExecutor(t).Execute(&controlv1.Command{
		CommandId:       "expired",
		CommandType:     protocol.CapabilitySystemPing,
		ExpiresAtUnixMs: 1,
	}, true)
	if result.Accepted || result.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_FAILED {
		t.Fatalf("execution = %+v", result)
	}
}

func TestRejectsSystemPingWithoutANonce(t *testing.T) {
	result := newExecutor(t).Execute(ping("missing-nonce", ""), true)
	if result.Accepted || result.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_FAILED {
		t.Fatalf("execution = %+v", result)
	}
}

func TestRejectsADuplicateCommandIdWithADifferentPayload(t *testing.T) {
	executor := newExecutor(t)
	executor.Execute(ping("command-1", "first"), true)
	duplicate := executor.Execute(ping("command-1", "second"), true)

	if duplicate.Accepted || duplicate.Result.GetError().GetCode() != "command_id_conflict" {
		t.Fatalf("duplicate = %+v", duplicate)
	}
}

func TestCommandResultsReplayFromTheDurableJournalAfterRestart(t *testing.T) {
	journal := controltest.Journal(t)
	command := ping("durable-command", "durable-nonce")
	first := executorWithJournal(t, journal).Execute(command, true)
	replayed := executorWithJournal(t, journal).Execute(command, true)

	if !first.Accepted || !replayed.Accepted || !proto.Equal(first.Result, replayed.Result) {
		t.Fatalf("first = %+v, replayed = %+v", first, replayed)
	}
}

func TestCommandRecoveryIgnoresDispatchTimestamps(t *testing.T) {
	journal := controltest.Journal(t)
	first := executorWithJournal(t, journal).Execute(ping("recovered-command", "nonce"), true)
	recovery := ping("recovered-command", "nonce")
	recovery.CreatedAtUnixMs = 123_456
	recovery.ExpiresAtUnixMs = math.MaxInt64 - 1

	recovered := executorWithJournal(t, journal).Execute(recovery, true)
	if !recovered.Accepted || !proto.Equal(first.Result, recovered.Result) {
		t.Fatalf("first = %+v, recovered = %+v", first, recovered)
	}
}

func TestTheCoolifyDrivenEndpointReconcileCommandIsNoLongerAccepted(t *testing.T) {
	cmd := controltest.Command("endpoint-snapshot-1", "discovery.corrosion.endpoints.reconcile.v1")
	if newExecutor(t).Execute(cmd, true).Accepted {
		t.Fatal("the removed command type was accepted")
	}
}

func TestInterruptedDurableCommandsAreNotExecutedAgain(t *testing.T) {
	journal := controltest.Journal(t)
	command := ping("interrupted-command", "nonce")
	if _, _, err := journal.Start(command.GetCommandId(), control.JournalRequest(command), 1); err != nil {
		t.Fatal(err)
	}

	execution := executorWithJournal(t, journal).Execute(command, true)
	if !execution.Accepted || execution.Result.GetError().GetCode() != "command_interrupted" {
		t.Fatalf("execution = %+v", execution)
	}
}

func TestCompletedCommandsReplayAfterTheRequestExpired(t *testing.T) {
	journal := controltest.Journal(t)
	command := ping("expired-replay", "nonce")
	command.ExpiresAtUnixMs = 1
	stored, _ := proto.Marshal(&controlv1.CommandResult{
		CommandId: command.GetCommandId(),
		Status:    controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
	})
	if _, _, err := journal.Start(command.GetCommandId(), control.JournalRequest(command), 1); err != nil {
		t.Fatal(err)
	}
	if err := journal.Finish(command.GetCommandId(), stored, 2); err != nil {
		t.Fatal(err)
	}

	execution := executorWithJournal(t, journal).Execute(command, true)
	if !execution.Accepted || execution.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
		t.Fatalf("execution = %+v", execution)
	}
}

func logsRead(id string, source controlv1.LogSource, limit uint32) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityLogsRead)
	cmd.Payload = &controlv1.Command_LogsRead{LogsRead: &controlv1.LogsReadRequest{Source: source, Limit: limit}}
	return cmd
}

func TestExecutesSentinelLogsReadCommands(t *testing.T) {
	execution := newExecutor(t).Execute(logsRead("logs-1", controlv1.LogSource_LOG_SOURCE_SENTINEL, 5), true)
	result := execution.Result.GetLogsRead()
	if !execution.Accepted || result.GetSource() != controlv1.LogSource_LOG_SOURCE_SENTINEL || len(result.GetEvents()) > 5 {
		t.Fatalf("execution = %+v", execution)
	}
}

func TestRejectsInvalidLogsReadRequests(t *testing.T) {
	for i, c := range []struct {
		source controlv1.LogSource
		limit  uint32
	}{
		{controlv1.LogSource_LOG_SOURCE_SENTINEL, 0},
		{controlv1.LogSource_LOG_SOURCE_SENTINEL, 501},
		{controlv1.LogSource_LOG_SOURCE_UNSPECIFIED, 10},
		{controlv1.LogSource(99), 10},
	} {
		if newExecutor(t).Execute(logsRead(string(rune('a'+i)), c.source, c.limit), true).Accepted {
			t.Errorf("source %v limit %d was accepted", c.source, c.limit)
		}
	}
	if newExecutor(t).Execute(logsRead("logs-not-granted", controlv1.LogSource_LOG_SOURCE_SENTINEL, 10), false).Accepted {
		t.Error("an ungranted logs.read was accepted")
	}
}

func TestLogsReadCommandsAreNotJournaledButOtherCommandsAre(t *testing.T) {
	journal := controltest.Journal(t)
	executor := executorWithJournal(t, journal)
	logs := logsRead("logs-unjournaled", controlv1.LogSource_LOG_SOURCE_SENTINEL, 10)
	pingCommand := ping("ping-journaled", "nonce")

	for _, cmd := range []*controlv1.Command{logs, logs, pingCommand} {
		if !executor.Execute(cmd, true).Accepted {
			t.Fatalf("%s was not accepted", cmd.GetCommandId())
		}
	}
	if state, _, err := journal.Lookup(logs.GetCommandId(), control.JournalRequest(logs)); err != nil || state != store.CommandMissing {
		t.Errorf("logs.read journal state = %v, %v", state, err)
	}
	if state, _, err := journal.Lookup(pingCommand.GetCommandId(), control.JournalRequest(pingCommand)); err != nil || state != store.CommandCompleted {
		t.Errorf("ping journal state = %v, %v", state, err)
	}
}

func TestJournalRequestDropsUnknownFieldsAndSortsMaps(t *testing.T) {
	build := controltest.Command("build-1", protocol.CapabilityImageBuild)
	build.Payload = &controlv1.Command_ImageBuild{ImageBuild: &controlv1.ImageBuildRequest{
		BuildArgs: map[string]string{"b": "2", "a": "1", "c": "3"},
	}}
	plain := control.JournalRequest(build)
	for range 20 {
		if string(control.JournalRequest(build)) != string(plain) {
			t.Fatal("the journal request of a map is not stable")
		}
	}
	withUnknown := proto.Clone(build).(*controlv1.Command)
	withUnknown.ProtoReflect().SetUnknown([]byte{0xF8, 0x07, 0x01}) // field 127, varint 1
	if string(control.JournalRequest(withUnknown)) != string(plain) {
		t.Fatal("an unknown field changed the journal request")
	}
}

func TestARefusedDeployNamesTheRefusedFieldByPayload(t *testing.T) {
	deploy := control.Handler{
		Type:         protocol.CapabilityWorkloadDeploy,
		NamesRefusal: true,
		Validate: func(cmd *controlv1.Command) error {
			if cmd.GetWorkloadDeploy() == nil {
				return control.ErrWrongPayload
			}
			return control.Fail("", "The container name is invalid.")
		},
	}
	executor := controltest.NewExecutor(t, controltest.NewNode(t), deploy)
	cmd := controltest.Command("deploy-1", protocol.CapabilitySystemPing)
	cmd.Payload = &controlv1.Command_WorkloadDeploy{WorkloadDeploy: &controlv1.WorkloadDeployRequest{}}
	message := executor.Execute(cmd, true).Result.GetError().GetMessage()
	if message != "The container name is invalid." {
		t.Fatalf("message = %q", message)
	}
	other := executor.Execute(ping("ping-expired", "nonce"), false).Result.GetError().GetMessage()
	if !strings.Contains(other, "invalid or expired") {
		t.Fatalf("message = %q", other)
	}
}
