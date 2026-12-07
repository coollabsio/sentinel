package ingress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func ingressCommand(id string, request *controlv1.IngressReconcileRequest) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityIngressReconcile)
	cmd.Payload = &controlv1.Command_IngressReconcile{IngressReconcile: request}
	return cmd
}

func ingressRequest(enabled bool, caddyVersion, hostname string) *controlv1.IngressReconcileRequest {
	return &controlv1.IngressReconcileRequest{
		Enabled:      enabled,
		CaddyVersion: caddyVersion,
		Revision:     2,
		Routes:       []*controlv1.IngressRoute{route(hostname, "web", 3000)},
		Names:        []*controlv1.WorkloadName{name("frontend", "web")},
	}
}

func TestExecutesCapabilityGatedIngressReconcilesAndWakesTheRenderer(t *testing.T) {
	node := controltest.NewNode(t)
	for file, contents := range map[string]string{
		"etc/corrosion/coolify-owner":     "10.240.0.2\n",
		"etc/corrosion/coolify-node-name": "worker-1\n",
	} {
		path := filepath.Join(node.Root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	features := New(node)
	executor := controltest.NewExecutor(t, node, features.Handlers...)
	state := filepath.Join(node.Root, "var/lib/coolify/network/ingress.state")

	if refused := executor.Execute(ingressCommand("ingress-0", ingressRequest(true, "v2.11.7", "app.example.com")), false); refused.Accepted {
		t.Fatal("a command without its capability must be refused")
	}
	if exists(state) {
		t.Fatal("a refused command must not enable ingress")
	}

	for index, hostname := range []string{"10.0.0.1", "*.example.com", "App.example.com"} {
		if invalid := executor.Execute(ingressCommand("ingress-invalid-"+string(rune('0'+index)), ingressRequest(true, "v2.11.7", hostname)), true); invalid.Accepted {
			t.Fatalf("%s must be refused", hostname)
		}
	}
	if exists(state) {
		t.Fatal("an invalid command must not enable ingress")
	}

	wrongVersion := executor.Execute(ingressCommand("ingress-1", ingressRequest(true, "v2.10.0", "app.example.com")), true)
	failure := controltest.Error(wrongVersion.Result)
	if !wrongVersion.Accepted || failure == nil || failure.GetCode() != "ingress_reconcile_failed" || !strings.Contains(failure.GetMessage(), "v2.11.7") {
		t.Fatalf("wrong version: %v", wrongVersion.Result)
	}
	if exists(state) {
		t.Fatal("a failed command must not enable ingress")
	}
	select {
	case <-node.Ingress.C():
		t.Fatal("a failed command must not wake the renderer")
	default:
	}

	enabled := executor.Execute(ingressCommand("ingress-2", ingressRequest(true, "v2.11.7", "app.example.com")), true)
	want := &controlv1.IngressReconcileResult{Enabled: true, CaddyVersion: "v2.11.7", Revision: 2, RouteCount: 1, NameCount: 1}
	if !proto.Equal(enabled.Result.GetIngressReconcile(), want) {
		t.Fatalf("enabled: %v", enabled.Result)
	}
	if !exists(state) {
		t.Fatal("ingress must be enabled")
	}
	// The renderer was woken: a stored permit completes immediately.
	select {
	case <-node.Ingress.C():
	case <-time.After(time.Second):
		t.Fatal("the renderer was not woken")
	}

	disabled := executor.Execute(ingressCommand("ingress-3", ingressRequest(false, "", "app.example.com")), true)
	result := disabled.Result.GetIngressReconcile()
	if result == nil || result.GetEnabled() || result.GetActive() || result.GetRouteCount() != 1 || result.GetNameCount() != 1 {
		t.Fatalf("disabled: %v", disabled.Result)
	}
	for _, path := range []string{state, filepath.Join(node.Root, "etc/coolify-ingress/caddy.json"), filepath.Join(node.Root, "etc/systemd/system/coolify-ingress.service")} {
		if exists(path) {
			t.Fatalf("%s must be removed", path)
		}
	}
}

func TestNewFillsTheIngressPorts(t *testing.T) {
	node := controltest.NewNode(t)
	features := New(node)
	if node.Ports.Ingress == nil || node.Ports.RenderIngress == nil {
		t.Fatal("New must fill the ingress ports")
	}
	var _ control.IngressUnit = node.Ports.Ingress
	if len(features.Services) != 2 || len(features.SystemInfo) != 1 {
		t.Fatalf("features %+v", features)
	}
	// Without ingress, the port renders nothing and the unit is off.
	if err := node.Ports.RenderIngress(); err != nil || node.Ports.Ingress.Enabled() || node.Ports.Ingress.Unit() != UnitText() {
		t.Fatalf("ports: %v", err)
	}
	info := &controlv1.SystemInfoResult{}
	features.SystemInfo[0](info)
	if len(info.GetIngressCertificates()) != 0 || info.GetIngressTlsKeyId() != "" {
		t.Fatalf("info %v", info)
	}
}
