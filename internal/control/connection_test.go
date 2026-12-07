package control_test

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/trust"
	"github.com/coollabsio/sentinel/internal/control/trust/trusttest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func mustURL(t *testing.T, raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func caConfig(path string, version uint64) config.ControlTLSConfig {
	return config.ControlTLSConfig{CaPath: path, TrustBundleVersion: version}
}

func connectEndpoint(u *url.URL, cfg config.ControlTLSConfig) error {
	conn, err := control.ConnectEndpoint(context.Background(), u, cfg)
	if conn != nil {
		conn.Close()
	}
	return err
}

func TestSelectsFluxTransportFromAssignmentUrlScheme(t *testing.T) {
	if transport, err := control.TransportFromURL(mustURL(t, "http://127.0.0.1:7443"), true); err != nil || transport != control.FluxPlaintext {
		t.Fatalf("http = %v, %v", transport, err)
	}
	if transport, err := control.TransportFromURL(mustURL(t, "https://flux.example.com:7443"), false); err != nil || transport != control.FluxTLS {
		t.Fatalf("https = %v, %v", transport, err)
	}
}

func TestRejectsPlaintextFluxUrlsOutsideDevelopment(t *testing.T) {
	endpoint := mustURL(t, "http://127.0.0.1:7443")
	if _, err := control.TransportFromURL(endpoint, false); !errors.Is(err, control.ErrPlaintextRejected) {
		t.Fatalf("err = %v", err)
	}
	if transport, err := control.TransportFromURL(endpoint, true); err != nil || transport != control.FluxPlaintext {
		t.Fatalf("development = %v, %v", transport, err)
	}
}

func TestPrivateCaConnectionVerifiesDnsAndIpIdentities(t *testing.T) {
	material := controltest.NewTLSMaterial(t, "localhost", "127.0.0.1", "::1")
	cfg := caConfig(controltest.WriteFile(t, "ca.pem", material.CAPEM), 1)
	ipv4 := controltest.StartFlux(t, controltest.FluxOptions{TLS: &material}).URL()
	dns := mustURL(t, "https://localhost:"+ipv4.Port())
	ipv6 := controltest.StartFlux(t, controltest.FluxOptions{TLS: &material, Address: "[::1]:0"}).URL()

	for _, endpoint := range []*url.URL{dns, ipv4, ipv6} {
		if err := connectEndpoint(endpoint, cfg); err != nil {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
}

func TestRejectsAFluxServerSignedByADifferentCa(t *testing.T) {
	server := controltest.NewTLSMaterial(t, "127.0.0.1")
	wrong := controltest.NewTLSMaterial(t, "127.0.0.1")
	cfg := caConfig(controltest.WriteFile(t, "ca.pem", wrong.CAPEM), 1)
	endpoint := controltest.StartFlux(t, controltest.FluxOptions{TLS: &server}).URL()

	if err := connectEndpoint(endpoint, cfg); !errors.Is(err, control.ErrConnection) {
		t.Fatalf("err = %v", err)
	}
}

func TestRejectsAFluxServerWithTheWrongIpIdentity(t *testing.T) {
	material := controltest.NewTLSMaterial(t, "localhost")
	cfg := caConfig(controltest.WriteFile(t, "ca.pem", material.CAPEM), 1)
	ipv4 := controltest.StartFlux(t, controltest.FluxOptions{TLS: &material}).URL()
	ipv6 := controltest.StartFlux(t, controltest.FluxOptions{TLS: &material, Address: "[::1]:0"}).URL()

	for _, endpoint := range []*url.URL{ipv4, ipv6} {
		if err := connectEndpoint(endpoint, cfg); !errors.Is(err, control.ErrConnection) {
			t.Errorf("%s: err = %v", endpoint, err)
		}
	}
}

func TestRejectsMissingOrInvalidPrivateCaBundles(t *testing.T) {
	endpoint := mustURL(t, "https://127.0.0.1:7443")
	cases := []struct {
		path string
		want error
	}{
		{filepath.Join(t.TempDir(), "missing.pem"), control.ErrMissingCA},
		{controltest.WriteFile(t, "empty.pem", ""), control.ErrMissingCA},
		{controltest.WriteFile(t, "text.pem", "not a certificate"), control.ErrInvalidCA},
		{controltest.WriteFile(t, "der.pem", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), control.ErrInvalidCA},
	}
	for _, c := range cases {
		if err := connectEndpoint(endpoint, caConfig(c.path, 1)); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", filepath.Base(c.path), err, c.want)
		}
	}
}

func TestRejectsAssignmentWithADifferentTrustBundleVersionBeforeConnecting(t *testing.T) {
	cfg := caConfig(filepath.Join(t.TempDir(), "missing-ca.pem"), 1)
	node := control.NewNode(t.TempDir(), "podman", "1.0.1", &cfg)
	agent := controltest.NewAgent(t, node, control.Features{})
	assignment := &control.Assignment{
		ServerID:            "server-uuid",
		FluxURL:             mustURL(t, "https://127.0.0.1:7443/"),
		Credential:          "credential",
		CredentialExpiresAt: time.Now().Add(time.Hour),
		ProtocolMin:         1,
		ProtocolMax:         1,
		HeartbeatInterval:   30 * time.Second,
		TrustBundleVersion:  2,
	}
	if err := agent.Connect(context.Background(), assignment); !errors.Is(err, control.ErrTrustBundleVersionMismatch) {
		t.Fatalf("err = %v", err)
	}
}

func TestRefreshesFluxCredentialsBeforeTheyExpire(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if got := control.CredentialRefreshDelay(now.Add(15*time.Minute), now); got != 14*time.Minute {
		t.Errorf("15 min = %v", got)
	}
	if got := control.CredentialRefreshDelay(now.Add(30*time.Second), now); got != time.Second {
		t.Errorf("30 s = %v", got)
	}
}

func trustUpdate(id string, version uint64, bundle string) *controlv1.Command {
	cmd := controltest.Command(id, protocol.CapabilityTrustBundleUpdate)
	cmd.CreatedAtUnixMs = 1
	cmd.Payload = &controlv1.Command_TrustBundleUpdate{TrustBundleUpdate: &controlv1.TrustBundleUpdateRequest{Version: version, BundlePem: bundle}}
	return cmd
}

func TestExecutesCapabilityGatedTrustBundleUpdates(t *testing.T) {
	old := trusttest.CAPEM(t, false)
	cfg := trusttest.DirectoryConfig(t, t.TempDir(), old, 1)
	dual := old + trusttest.CAPEM(t, false)
	node := controltest.NewNode(t)
	node.ControlTLS = &cfg
	executor := controltest.NewExecutor(t, node)

	if refused := executor.Execute(trustUpdate("trust-0", 2, dual), false); refused.Accepted || trust.InstalledVersion(cfg) != 1 {
		t.Fatalf("refused = %+v, version %d", refused, trust.InstalledVersion(cfg))
	}
	installed := executor.Execute(trustUpdate("trust-1", 2, dual), true)
	if result := installed.Result.GetTrustBundleUpdate(); !installed.Accepted || result.GetInstalledVersion() != 2 || !result.GetChanged() {
		t.Fatalf("installed = %+v", installed)
	}
	downgrade := executor.Execute(trustUpdate("trust-2", 1, old), true)
	if downgrade.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_FAILED || downgrade.Result.GetError().GetCode() != "trust_bundle_update_failed" {
		t.Fatalf("downgrade = %+v", downgrade)
	}
	unavailable := newExecutor(t).Execute(trustUpdate("trust-3", 2, dual), true)
	if unavailable.Result.GetError().GetCode() != "trust_bundle_unavailable" {
		t.Fatalf("unavailable = %+v", unavailable)
	}
}

func TestReconnectsWithAnUpdatedTrustBundleWithoutARestart(t *testing.T) {
	material := controltest.NewTLSMaterial(t, "127.0.0.1")
	old := trusttest.CAPEM(t, false)
	cfg := trusttest.DirectoryConfig(t, t.TempDir(), old, 1)
	endpoint := controltest.StartFlux(t, controltest.FluxOptions{TLS: &material}).URL()

	if err := connectEndpoint(endpoint, cfg); !errors.Is(err, control.ErrConnection) {
		t.Fatalf("before the update: %v", err)
	}
	node := controltest.NewNode(t)
	node.ControlTLS = &cfg
	update := controltest.NewExecutor(t, node).Execute(trustUpdate("trust-1", 2, old+material.CAPEM), true)
	if update.Result.GetStatus() != controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
		t.Fatalf("update = %+v", update)
	}
	if err := connectEndpoint(endpoint, cfg); err != nil {
		t.Fatalf("after the update: %v", err)
	}
	if version := trust.InstalledVersion(cfg); version != 2 {
		t.Fatalf("installed version = %d", version)
	}
}

// plaintextAgent is an agent that may reach a plaintext fake Flux.
func plaintextAgent(t *testing.T, features control.Features) *control.Agent {
	cfg := config.ControlTLSConfig{CaPath: filepath.Join(t.TempDir(), "ca.pem"), TrustBundleVersion: 1, AllowPlaintext: true}
	node := controltest.NewNode(t)
	node.ControlTLS = &cfg
	return controltest.NewAgent(t, node, features)
}

func TestARefusedCommandOnTheConnectionGetsOnlyAResult(t *testing.T) {
	flux := controltest.StartFlux(t, controltest.FluxOptions{Accepted: []string{protocol.CapabilitySystemInfo}})
	controltest.Connect(t, plaintextAgent(t, control.Features{}), flux.Assignment())
	session := flux.Accept(t)

	accepted, result := session.Execute(ping("not-granted", "nonce"))
	if accepted || result.GetError().GetCode() != "invalid_command" {
		t.Fatalf("accepted = %v, result = %v", accepted, result)
	}
}

func TestSendsHelloWithTheOfferedCapabilitiesAndCredential(t *testing.T) {
	flux := controltest.StartFlux(t, controltest.FluxOptions{})
	controltest.Connect(t, plaintextAgent(t, control.Features{}), flux.Assignment())
	session := flux.Accept(t)

	hello := session.Hello
	if hello.GetServerId() != "server-uuid" || hello.GetSentinelVersion() != controltest.Version ||
		hello.GetProtocolMin() != 1 || hello.GetProtocolMax() != 1 || hello.GetTrustBundleVersion() != 1 ||
		len(hello.GetCapabilities()) != len(control.HelloCapabilities()) {
		t.Fatalf("hello = %v", hello)
	}
	if session.Authorization != "Bearer test-credential" {
		t.Fatalf("authorization = %q", session.Authorization)
	}
	accepted, result := session.Execute(ping("over-the-wire", "nonce-1"))
	if !accepted || result.GetSystemPing().GetNonce() != "nonce-1" {
		t.Fatalf("accepted = %v, result = %v", accepted, result)
	}
	if link, ok := control.CurrentFluxLink(); !ok || link.Credential != "test-credential" {
		t.Fatalf("flux link = %+v, %v", link, ok)
	}
}

func TestEndsTheConnectionOnAShutdownHint(t *testing.T) {
	flux := controltest.StartFlux(t, controltest.FluxOptions{})
	agent := plaintextAgent(t, control.Features{})
	done := make(chan error, 1)
	go func() { done <- agent.Connect(context.Background(), flux.Assignment()) }()
	session := flux.Accept(t)
	session.Execute(ping("before-hint", "nonce"))

	session.Send(&controlv1.ControlMessage{Message: &controlv1.ControlMessage_ShutdownHint{ShutdownHint: &controlv1.ShutdownHint{}}})
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(controltest.Timeout):
		t.Fatal("the agent kept the connection after a shutdown hint")
	}
	if _, ok := control.CurrentFluxLink(); ok {
		t.Fatal("the Flux link outlived its connection")
	}
}

func TestFailsTheHandshakeWithoutAWelcome(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 10 s handshake timeout")
	}
	flux := controltest.StartFlux(t, controltest.FluxOptions{NoWelcome: true})
	err := plaintextAgent(t, control.Features{}).Connect(context.Background(), flux.Assignment())
	if !errors.Is(err, control.ErrHandshake) {
		t.Fatalf("err = %v", err)
	}
}

func TestAReadOnlyCommandDoesNotWaitBehindTheSerialLane(t *testing.T) {
	flux := controltest.StartFlux(t, controltest.FluxOptions{})
	agent := plaintextAgent(t, control.Features{})
	controltest.Connect(t, agent, flux.Assignment())
	session := flux.Accept(t)

	// A long command holds the serial lane.
	release := make(chan struct{})
	held := make(chan struct{})
	go agent.Node().Commands.Exclusive(func() {
		close(held)
		<-release
	})
	<-held
	session.Send(&controlv1.ControlMessage{Message: &controlv1.ControlMessage_Command{Command: trustUpdate("serial", 2, "bundle")}})
	session.Send(&controlv1.ControlMessage{Message: &controlv1.ControlMessage_Command{Command: ping("read", "read")}})

	first := session.Next(func(m *controlv1.AgentMessage) bool { return m.GetCommandResult() != nil })
	if id := first.GetCommandResult().GetCommandId(); id != "read" {
		t.Fatalf("first result = %s", id)
	}
	close(release)
	second := session.Next(func(m *controlv1.AgentMessage) bool { return m.GetCommandResult() != nil })
	if id := second.GetCommandResult().GetCommandId(); id != "serial" {
		t.Fatalf("second result = %s", id)
	}

	read := agent.ReadExecutor()
	for _, command := range []string{protocol.CapabilitySystemPing, protocol.CapabilitySystemInfo, protocol.CapabilityContainerList, protocol.CapabilityLogsRead} {
		if !read.ReadOnly(command) {
			t.Errorf("%s is not read-only", command)
		}
	}
	for _, command := range []string{protocol.CapabilityTrustBundleUpdate, protocol.CapabilityWorkloadDeploy, protocol.CapabilityFirewallInspect, protocol.CapabilityVolumeBackup} {
		if read.ReadOnly(command) {
			t.Errorf("%s is read-only", command)
		}
	}
}
