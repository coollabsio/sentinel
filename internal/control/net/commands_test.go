package net_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/net"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func executor(t *testing.T) (*control.Node, *control.Executor) {
	t.Helper()
	node := controltest.NewNode(t)
	features := net.New(node)
	return node, controltest.NewExecutor(t, node, features.Handlers...)
}

func corrosionReconcileCommand(id, nodeDNSName string) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityCorrosionReconcile)
	cmd.Payload = &controlv1.Command_CorrosionReconcile{CorrosionReconcile: &controlv1.CorrosionReconcileRequest{
		Version:     "v1.0.0",
		ClusterId:   "cluster-one",
		BindAddress: "10.240.0.2",
		NodeDnsName: nodeDNSName,
	}}
	return cmd
}

func TestExecutesTypedWireguardInspectionWithoutExposingAPrivateKey(t *testing.T) {
	_, commands := executor(t)
	cmd := controltest.Command("network-inspect-1", protocol.CapabilityWireguardInspect)
	cmd.CreatedAtUnixMs = 1
	cmd.Payload = &controlv1.Command_WireguardInspect{WireguardInspect: &controlv1.WireguardInspectRequest{
		Interface:        "coolify0",
		ExpectedRevision: 1,
		ExpectedHash:     "expected",
	}}
	execution := commands.Execute(cmd, true)
	if !execution.Accepted || execution.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
		t.Fatalf("execution = %v", execution.Result)
	}
	state := execution.Result.GetWireguardInspect()
	if state == nil {
		t.Fatal("missing inspection result")
	}
	if state.GetInterface() != "coolify0" || !state.GetDrifted() {
		t.Fatalf("state = %v", state)
	}
	if strings.Contains(strings.ToLower(fmt.Sprint(state)), "private") {
		t.Fatal("the result mentions a private key")
	}
}

func TestCorrosionReconcileCommandWritesTheNodeDnsName(t *testing.T) {
	node, commands := executor(t)
	execution := commands.Execute(corrosionReconcileCommand("corrosion-1", "worker-1"), true)
	if !execution.Accepted || execution.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
		t.Fatalf("execution = %v", execution.Result)
	}
	contents, err := os.ReadFile(filepath.Join(node.Root, "etc/corrosion/coolify-node-name"))
	if err != nil || string(contents) != "worker-1\n" {
		t.Fatalf("node name = %q, %v", contents, err)
	}
}

func TestCorrosionReconcileCommandRejectsAMissingOrInvalidNodeDnsName(t *testing.T) {
	for index, invalid := range []string{"", "worker.1", "-worker"} {
		node, commands := executor(t)
		execution := commands.Execute(corrosionReconcileCommand(fmt.Sprintf("corrosion-invalid-%d", index), invalid), true)
		if execution.Accepted {
			t.Fatalf("%q was accepted", invalid)
		}
		for _, relative := range []string{"etc/corrosion/coolify-node-name", "etc/corrosion/config.toml"} {
			if _, err := os.Stat(filepath.Join(node.Root, relative)); err == nil {
				t.Fatalf("%q wrote %s", invalid, relative)
			}
		}
	}
}
