package images

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// fakeWorkloadPodman answers `container inspect` with a running workload
// for "coolify-app", an unmanaged container for "unmanaged" and a stopped
// workload for "stopped". `exec` runs its command after the container ID
// and the Podman options, so the test decides what runs "in" the container.
func fakeWorkloadPodman(t *testing.T) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "fake-podman")
	contents := fmt.Sprintf(`#!/bin/sh
if [ "$1 $2" = "container inspect" ]; then
  case "$3" in
    coolify-app) echo '[{"Id":"%[1]s","Config":{"Labels":{"coolify.managed":"true","coolify.workload":"app"}},"State":{"Running":true}}]' ;;
    unmanaged) echo '[{"Id":"%[1]s","Config":{"Labels":{"coolify.managed":"true"}},"State":{"Running":true}}]' ;;
    stopped) echo '[{"Id":"%[1]s","Config":{"Labels":{"coolify.managed":"true","coolify.workload":"app"}},"State":{"Running":false}}]' ;;
    *) echo '[]'; echo "Error: no such container $3" >&2; exit 125 ;;
  esac
  exit 0
fi
if [ "$1" = exec ]; then
  shift
  while [ "$1" != %[1]s ]; do shift; done
  shift
  exec "$@"
fi
exit 125
`, managedContainerIDValue)
	must(t, os.WriteFile(script, []byte(contents), 0o700))
	return script
}

func TestWorkloadContainerIDAcceptsOnlyRunningWorkloads(t *testing.T) {
	podman := fakeWorkloadPodman(t)
	if id, err := runningWorkloadContainer(podman, "coolify-app"); err != nil || id != managedContainerIDValue {
		t.Fatalf("id = %q, %v", id, err)
	}
	for name, want := range map[string]string{
		"unmanaged": "The container is not a workload that Coolify manages.",
		"stopped":   "The container is not running.",
		"missing":   "The container does not exist.",
	} {
		if _, err := runningWorkloadContainer(podman, name); errText(err) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	service := []byte(`[{"Id":"ab","Config":{"Labels":{"coolify.managed":"true","coolify.workload":"x","coolify.service":""}},"State":{"Running":true}}]`)
	if _, err := workloadContainerID(service); errText(err) != "The container is not a workload that Coolify manages." {
		t.Fatal(err)
	}
}

func execCommand(id, execID string, timeout uint32, argv ...string) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityWorkloadExec)
	cmd.Payload = &controlv1.Command_WorkloadExec{WorkloadExec: &controlv1.WorkloadExecRequest{
		ExecId: execID, Container: "coolify-app", Argv: argv, TimeoutSeconds: timeout,
	}}
	return cmd
}

// pollExec repeats the exec command until it is no longer running.
func pollExec(t *testing.T, executor *control.Executor, execID string, timeout uint32, argv ...string) *controlv1.WorkloadExecResult {
	t.Helper()
	deadline := time.Now().Add(controltest.Timeout)
	for poll := 0; ; poll++ {
		execution := executor.Execute(execCommand(fmt.Sprintf("%s-%d", execID, poll), execID, timeout, argv...), true)
		result := execution.Result.GetWorkloadExec()
		if result == nil {
			t.Fatalf("result = %v", execution.Result)
		}
		if result.GetState() != "running" {
			return result
		}
		if time.Now().After(deadline) {
			t.Fatal("the command did not end")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRunsAnExecInTheBackgroundAndReportsItsOutput(t *testing.T) {
	executor, _ := unitExecutor(t, fakeWorkloadPodman(t))
	argv := []string{"sh", "-c", "echo out; echo err >&2; exit 3"}
	first := executor.Execute(execCommand("exec-start", "e1", 60, argv...), true)
	if state := first.Result.GetWorkloadExec().GetState(); state != "running" {
		t.Fatalf("first state = %v", first.Result)
	}
	result := pollExec(t, executor, "e1", 60, argv...)
	if result.GetState() != "failed" || result.ExitCode == nil || *result.ExitCode != 3 ||
		string(result.GetOutput()) != "out\nerr\n" || result.GetTimedOut() || result.GetError() != "" {
		t.Fatalf("result = %v", result)
	}
	if ok := pollExec(t, executor, "e2", 60, "true"); ok.GetState() != "succeeded" || *ok.ExitCode != 0 {
		t.Fatalf("result = %v", ok)
	}
	other := executor.Execute(execCommand("exec-other", "e1", 60, "true"), true)
	if got := other.Result.GetError(); got.GetCode() != "workload_exec_failed" || got.GetMessage() != "The exec ID was used for another command." {
		t.Fatalf("result = %v", other.Result)
	}
	if journaled := executor.Execute(execCommand("exec-start", "e1", 60, argv...), true); journaled.Result.GetWorkloadExec() == nil {
		t.Fatalf("a repeated command ID is not run again: %v", journaled.Result)
	}
}

func TestAnExecThatRunsTooLongIsStopped(t *testing.T) {
	executor, _ := unitExecutor(t, fakeWorkloadPodman(t))
	result := pollExec(t, executor, "slow", 1, "sleep", "30")
	if result.GetState() != "failed" || !result.GetTimedOut() || result.ExitCode != nil ||
		result.GetError() != "The command did not finish in 1 seconds." {
		t.Fatalf("result = %v", result)
	}
}

func terminalCommand(id, sessionID string, cols, rows uint32) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityWorkloadTerminal)
	cmd.Payload = &controlv1.Command_WorkloadTerminal{WorkloadTerminal: &controlv1.WorkloadTerminalRequest{
		SessionId: sessionID, Container: "coolify-app", Cols: cols, Rows: rows,
	}}
	return cmd
}

func terminalInput(input *controlv1.TerminalInput) *controlv1.ControlMessage {
	return &controlv1.ControlMessage{Message: &controlv1.ControlMessage_TerminalInput{TerminalInput: input}}
}

// terminalFlux connects an agent with this unit, whose podman runs shell
// as the container's shell, to a fake Flux that accepts every capability.
func terminalFlux(t *testing.T, shell string) (*controltest.Session, *terminals) {
	t.Helper()
	podman := fakeWorkloadPodman(t)
	// The fake container shell replaces the Podman exec arguments.
	wrapper := filepath.Join(t.TempDir(), "podman")
	must(t, os.WriteFile(wrapper, []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = exec ]; then exec sh -c '%s'; fi\nexec '%s' \"$@\"\n", shell, podman)), 0o700))
	node := controltest.NewNode(t)
	node.Podman = wrapper
	node.ControlTLS = &config.ControlTLSConfig{CaPath: filepath.Join(t.TempDir(), "ca.pem"), TrustBundleVersion: 1, AllowPlaintext: true}
	features := New(node)
	agent := controltest.NewAgent(t, node, features)
	flux := controltest.StartFlux(t, controltest.FluxOptions{})
	controltest.Connect(t, agent, flux.Assignment())
	return flux.Accept(t), features.Terminal.(*terminals)
}

// readTerminal collects the stdout of session until it contains want, and
// acknowledges every frame like Flux.
func readTerminal(t *testing.T, flux *controltest.Session, session, want string) string {
	t.Helper()
	var output strings.Builder
	for !strings.Contains(output.String(), want) {
		message := flux.Next(func(m *controlv1.AgentMessage) bool { return m.GetTerminalOutput().GetSessionId() == session })
		frame := message.GetTerminalOutput()
		if frame.GetExit() != nil {
			t.Fatalf("the session ended (%v) before %q in %q", frame.GetExit(), want, output.String())
		}
		output.Write(frame.GetStdout())
		flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: session, Frame: &controlv1.TerminalInput_Ack{Ack: uint32(len(frame.GetStdout()))}}))
	}
	return output.String()
}

func terminalExit(t *testing.T, flux *controltest.Session, session string) *controlv1.TerminalExit {
	t.Helper()
	message := flux.Next(func(m *controlv1.AgentMessage) bool { return m.GetTerminalOutput().GetExit() != nil })
	if got := message.GetTerminalOutput().GetSessionId(); got != session {
		t.Fatalf("exit of %s", got)
	}
	return message.GetTerminalOutput().GetExit()
}

func TestATerminalRunsOnAPtyWithResizesInputAndTheExitCode(t *testing.T) {
	flux, _ := terminalFlux(t, `[ -t 0 ] && echo tty=yes; echo size=$(stty size); read line; echo got=$line; echo size=$(stty size); exit 7`)
	accepted, result := flux.Execute(terminalCommand("terminal-1", "s1", 80, 24))
	if !accepted || result.GetWorkloadTerminal().GetSessionId() != "s1" {
		t.Fatalf("accepted = %v, result = %v", accepted, result)
	}
	readTerminal(t, flux, "s1", "size=24 80")
	flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: "s1", Frame: &controlv1.TerminalInput_Resize{Resize: &controlv1.TerminalSize{Cols: 100, Rows: 30}}}))
	// An invalid size is ignored.
	flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: "s1", Frame: &controlv1.TerminalInput_Resize{Resize: &controlv1.TerminalSize{Cols: 0, Rows: 30}}}))
	flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: "s1", Frame: &controlv1.TerminalInput_Stdin{Stdin: []byte("hello\n")}}))
	output := readTerminal(t, flux, "s1", "size=30 100")
	if !strings.Contains(output, "got=hello") {
		t.Fatalf("output = %q", output)
	}
	exit := terminalExit(t, flux, "s1")
	if exit.GetReason() != "exited" || exit.ExitCode == nil || *exit.ExitCode != 7 {
		t.Fatalf("exit = %v", exit)
	}
	// The ended session no longer holds its ID.
	if accepted, result := flux.Execute(terminalCommand("terminal-2", "s1", 80, 24)); !accepted || result.GetWorkloadTerminal() == nil {
		t.Fatalf("accepted = %v, result = %v", accepted, result)
	}
}

func TestATerminalEndsOnCloseOrWithoutFramesFromFlux(t *testing.T) {
	flux, terminals := terminalFlux(t, `echo ready; sleep 60`)
	if _, result := flux.Execute(terminalCommand("terminal-close", "s1", 80, 24)); result.GetWorkloadTerminal() == nil {
		t.Fatalf("result = %v", result)
	}
	readTerminal(t, flux, "s1", "ready")
	if _, result := flux.Execute(terminalCommand("terminal-again", "s1", 80, 24)); result.GetError().GetMessage() != "The session ID is already in use." {
		t.Fatalf("result = %v", result)
	}
	flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: "s1", Frame: &controlv1.TerminalInput_Close{Close: true}}))
	if exit := terminalExit(t, flux, "s1"); exit.GetReason() != "closed" || exit.ExitCode != nil {
		t.Fatalf("exit = %v", exit)
	}

	terminals.orphanAfter = 300 * time.Millisecond
	terminals.watchInterval = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go terminals.watchOrphans(ctx)
	if _, result := flux.Execute(terminalCommand("terminal-idle", "s2", 80, 24)); result.GetWorkloadTerminal() == nil {
		t.Fatalf("result = %v", result)
	}
	if exit := terminalExit(t, flux, "s2"); exit.GetReason() != "idle" || exit.ExitCode != nil {
		t.Fatalf("exit = %v", exit)
	}
}

func TestATerminalRefusesOversizedInput(t *testing.T) {
	flux, _ := terminalFlux(t, `echo ready; sleep 60`)
	if _, result := flux.Execute(terminalCommand("terminal-big", "s1", 80, 24)); result.GetWorkloadTerminal() == nil {
		t.Fatalf("result = %v", result)
	}
	readTerminal(t, flux, "s1", "ready")
	flux.Send(terminalInput(&controlv1.TerminalInput{SessionId: "s1", Frame: &controlv1.TerminalInput_Stdin{Stdin: make([]byte, inputFrameBytes+1)}}))
	if exit := terminalExit(t, flux, "s1"); exit.GetReason() != "input frame is too large" {
		t.Fatalf("exit = %v", exit)
	}
}

func TestTerminalOutputWaitsForAcknowledgements(t *testing.T) {
	s := &session{changed: make(chan struct{}), ended: make(chan struct{})}
	for range windowFrames {
		if !s.waitForWindow(1) {
			t.Fatal("the window is full too early")
		}
	}
	waited := make(chan bool)
	go func() { waited <- s.waitForWindow(1) }()
	select {
	case <-waited:
		t.Fatal("a frame beyond the window was sent")
	case <-time.After(100 * time.Millisecond):
	}
	terminals := &terminals{sessions: map[string]*session{"s": s}}
	terminals.Input(&controlv1.TerminalInput{SessionId: "s", Frame: &controlv1.TerminalInput_Ack{Ack: 1}})
	if !<-waited {
		t.Fatal("the acknowledged window did not open")
	}
}
