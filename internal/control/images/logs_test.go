package images

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/store"
)

const managedContainerIDValue = "4f1c2b0e9d8a7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b"

// fakeLogsPodman records its arguments, answers `container inspect` for
// coolify-app (managed), unmanaged, and anything else (missing), and prints
// interleaved stdout and stderr lines for `logs`.
func fakeLogsPodman(t *testing.T, root string) string {
	t.Helper()
	script := filepath.Join(root, "fake-podman")
	contents := fmt.Sprintf(`#!/bin/sh
echo "$@" >> '%[1]s/podman.log'
if [ "$1 $2" = "container inspect" ]; then
  case "$3" in
    coolify-app) echo '[{"Id":"%[2]s","Name":"coolify-app","Config":{"Labels":{"coolify.managed":"true"}}}]' ;;
    unmanaged) echo '[{"Id":"%[2]s","Name":"unmanaged","Config":{"Labels":{"coolify.managed":"false"}}}]' ;;
    *) echo '[]'; echo "Error: no such container $3" >&2; exit 125 ;;
  esac
  exit 0
fi
if [ "$1" = logs ]; then
  echo '2026-10-06T10:00:00.000000001Z out one'
  echo '2026-10-06T10:00:00.000000002Z err one' >&2
  echo '2026-10-06T10:00:00.000000003Z out two'
  echo '2026-10-06T10:00:00.000000004Z err two' >&2
  exit 0
fi
exit 125
`, root, managedContainerIDValue)
	must(t, os.WriteFile(script, []byte(contents), 0o700))
	return script
}

func containerLogsCommand(id, name string, lines uint32, since *int64) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityContainerLogs)
	cmd.Payload = &controlv1.Command_ContainerLogs{ContainerLogs: &controlv1.ContainerLogsRequest{
		Name: name, Lines: lines, SinceUnixSeconds: since,
	}}
	return cmd
}

func commandErrorMessage(t *testing.T, result *controlv1.CommandResult) string {
	t.Helper()
	failure := result.GetError()
	if failure == nil {
		t.Fatalf("expected a command error, got %v", result)
	}
	if failure.GetCode() != "container_logs_failed" {
		t.Fatalf("code = %s", failure.GetCode())
	}
	return failure.GetMessage()
}

// unitExecutor is the serial executor of an agent with this unit, whose
// node runs podman.
func unitExecutor(t *testing.T, podman string) (*control.Executor, *store.CommandJournal) {
	t.Helper()
	node := controltest.NewNode(t)
	node.Podman = podman
	journal := controltest.Journal(t)
	control.NewAgent(node, journal, New(node))
	return node.Commands, journal
}

func ptr[T any](value T) *T { return &value }

func TestValidatesContainerLogsRequests(t *testing.T) {
	valid := func() *controlv1.ContainerLogsRequest {
		return &controlv1.ContainerLogsRequest{Name: "coolify-app", Lines: 100}
	}
	must(t, validateLogs(valid()))
	for _, lines := range []uint32{1, 10_000} {
		request := valid()
		request.Lines = lines
		must(t, validateLogs(request))
	}
	request := valid()
	request.SinceUnixSeconds = ptr[int64](1)
	must(t, validateLogs(request))

	for _, name := range []string{"", ".hidden", "-flag", "a b", "a;rm", "a/b", "$(id)", strings.Repeat("a", 129)} {
		request := valid()
		request.Name = name
		if validateLogs(request) == nil {
			t.Errorf("name %q is accepted", name)
		}
	}
	for _, lines := range []uint32{0, 10_001} {
		request := valid()
		request.Lines = lines
		if validateLogs(request) == nil {
			t.Errorf("%d lines are accepted", lines)
		}
	}
	for _, since := range []int64{0, -1} {
		request := valid()
		request.SinceUnixSeconds = &since
		if validateLogs(request) == nil {
			t.Errorf("since %d is accepted", since)
		}
	}
}

func TestRejectsInvalidOrUngrantedContainerLogsCommands(t *testing.T) {
	for index, c := range []struct {
		name  string
		lines uint32
		since *int64
	}{
		{"", 10, nil},
		{"bad name", 10, nil},
		{"coolify-app", 0, nil},
		{"coolify-app", 10_001, nil},
		{"coolify-app", 10, ptr[int64](0)},
	} {
		executor, _ := unitExecutor(t, "podman")
		execution := executor.Execute(containerLogsCommand(fmt.Sprintf("container-logs-invalid-%d", index), c.name, c.lines, c.since), true)
		if execution.Accepted {
			t.Errorf("%q %d %v is accepted", c.name, c.lines, c.since)
		}
	}
	executor, _ := unitExecutor(t, "podman")
	if executor.Execute(containerLogsCommand("container-logs-not-granted", "coolify-app", 10, nil), false).Accepted {
		t.Fatal("an ungranted command is accepted")
	}
}

func TestBuildsPodmanContainerLogsArgumentsWithoutAShell(t *testing.T) {
	if got := podmanInspectArgs("coolify-app"); !slices.Equal(got, []string{"container", "inspect", "coolify-app"}) {
		t.Fatal(got)
	}
	if got := podmanLogsArgs(managedContainerIDValue, 100, nil); !slices.Equal(got, []string{"logs", "--timestamps", "--tail", "100", managedContainerIDValue}) {
		t.Fatal(got)
	}
	if got := podmanLogsArgs(managedContainerIDValue, 5, ptr[int64](1_700_000_000)); !slices.Equal(got, []string{
		"logs", "--timestamps", "--tail", "5", "--since", "1700000000", managedContainerIDValue,
	}) {
		t.Fatal(got)
	}
}

func TestOnlyReadsLogsOfContainersManagedByCoolify(t *testing.T) {
	managed := func(labels any) []byte {
		data, err := json.Marshal([]any{map[string]any{
			"Id":     managedContainerIDValue,
			"Name":   "coolify-app",
			"Config": map[string]any{"Labels": labels},
		}})
		must(t, err)
		return data
	}
	if id, err := managedContainerID(managed(map[string]any{"coolify.managed": "true"})); err != nil || id != managedContainerIDValue {
		t.Fatalf("id = %q, %v", id, err)
	}
	for _, labels := range []any{
		map[string]any{"coolify.managed": "false"},
		map[string]any{"coolify.managed": "TRUE"},
		map[string]any{"coolify.managed": true},
		map[string]any{"other": "true"},
		map[string]any{},
		nil,
	} {
		if _, err := managedContainerID(managed(labels)); errText(err) != "The container is not managed by Coolify." {
			t.Errorf("%v: %v", labels, err)
		}
	}
	if _, err := managedContainerID([]byte("[]")); errText(err) != "The container does not exist." {
		t.Fatal(err)
	}
	if _, err := managedContainerID([]byte("not json")); errText(err) != "Podman returned invalid container data." {
		t.Fatal(err)
	}
	badID, _ := json.Marshal([]any{map[string]any{
		"Id":     "abc; rm -rf /",
		"Config": map[string]any{"Labels": map[string]any{"coolify.managed": "true"}},
	}})
	if _, err := managedContainerID(badID); errText(err) != "Podman returned invalid container data." {
		t.Fatal(err)
	}
}

func TestContainerLogsTruncationKeepsTheNewestWholeLines(t *testing.T) {
	output := []byte("line one\nline two\nline three\n")
	for _, c := range []struct {
		input     []byte
		max       int
		want      string
		truncated bool
	}{
		{output, len(output), string(output), false},
		// The cut lands inside "line two", so the partial line is dropped too.
		{output, 16, "line three\n", true},
		// The cut lands exactly on a line start.
		{output, 20, "line two\nline three\n", true},
		// One line longer than the limit keeps its newest bytes.
		{[]byte("0123456789"), 4, "6789", true},
	} {
		kept, truncated := keepNewest(c.input, c.max)
		if string(kept) != c.want || truncated != c.truncated {
			t.Errorf("keepNewest(%q, %d) = %q, %v", c.input, c.max, kept, truncated)
		}
	}

	var lines []byte
	for index := range 50_000 {
		lines = append(lines, fmt.Sprintf("2026-10-06T10:00:00Z line %d\n", index)...)
	}
	streamed, err := readNewest(bytes.NewReader(lines), 1_000)
	must(t, err)
	if len(streamed) > 2*1_001 {
		t.Fatalf("streamed %d bytes", len(streamed))
	}
	kept, truncated := keepNewest(streamed, 1_000)
	want, _ := keepNewest(lines, 1_000)
	if !truncated || !bytes.Equal(kept, want) || len(kept) > 1_000 ||
		!bytes.HasSuffix(kept, []byte("line 49999\n")) || !bytes.HasPrefix(kept, []byte("2026-10-06T10:00:00Z line ")) {
		t.Fatalf("kept = %q, truncated = %v", kept, truncated)
	}
}

func TestReadsManagedContainerLogsWithStdoutAndStderrInOrder(t *testing.T) {
	root := t.TempDir()
	executor, _ := unitExecutor(t, fakeLogsPodman(t, root))

	execution := executor.Execute(containerLogsCommand("container-logs-1", "coolify-app", 100, ptr[int64](1_700_000_000)), true)
	if !execution.Accepted {
		t.Fatal("not accepted")
	}
	result := execution.Result.GetContainerLogs()
	if result == nil {
		t.Fatalf("expected container logs, got %v", execution.Result)
	}
	if result.GetName() != "coolify-app" || result.GetTruncated() {
		t.Fatalf("result = %v", result)
	}
	want := "2026-10-06T10:00:00.000000001Z out one\n" +
		"2026-10-06T10:00:00.000000002Z err one\n" +
		"2026-10-06T10:00:00.000000003Z out two\n" +
		"2026-10-06T10:00:00.000000004Z err two\n"
	if result.GetLogs() != want {
		t.Fatalf("logs = %q", result.GetLogs())
	}
	log, err := os.ReadFile(filepath.Join(root, "podman.log"))
	must(t, err)
	if want := "container inspect coolify-app\nlogs --timestamps --tail 100 --since 1700000000 " + managedContainerIDValue + "\n"; string(log) != want {
		t.Fatalf("podman log = %q", log)
	}
}

func TestRefusesToReadLogsOfUnmanagedOrMissingContainers(t *testing.T) {
	root := t.TempDir()
	executor, _ := unitExecutor(t, fakeLogsPodman(t, root))

	unmanaged := executor.Execute(containerLogsCommand("container-logs-unmanaged", "unmanaged", 10, nil), true)
	if !unmanaged.Accepted {
		t.Fatal("not accepted")
	}
	if got := commandErrorMessage(t, unmanaged.Result); got != "The container is not managed by Coolify." {
		t.Fatal(got)
	}
	missing := executor.Execute(containerLogsCommand("container-logs-missing", "missing", 10, nil), true)
	if !missing.Accepted {
		t.Fatal("not accepted")
	}
	if got := commandErrorMessage(t, missing.Result); got != "The container does not exist." {
		t.Fatal(got)
	}
	// Podman never read the logs of either container.
	log, err := os.ReadFile(filepath.Join(root, "podman.log"))
	must(t, err)
	if string(log) != "container inspect unmanaged\ncontainer inspect missing\n" {
		t.Fatalf("podman log = %q", log)
	}
}

func TestContainerLogsCommandsAreNotJournaled(t *testing.T) {
	root := t.TempDir()
	executor, journal := unitExecutor(t, fakeLogsPodman(t, root))
	logs := containerLogsCommand("container-logs-unjournaled", "coolify-app", 10, nil)

	for range 2 {
		if !executor.Execute(logs, true).Accepted {
			t.Fatal("not accepted")
		}
	}
	if state, _, err := journal.Lookup(logs.GetCommandId(), control.JournalRequest(logs)); err != nil || state != store.CommandMissing {
		t.Fatalf("journal state = %v, %v", state, err)
	}
	// A repeated ID reads the logs again instead of replaying a result.
	log, err := os.ReadFile(filepath.Join(root, "podman.log"))
	must(t, err)
	if count := strings.Count(string(log), "logs --timestamps"); count != 2 {
		t.Fatalf("logs read %d times", count)
	}
}
