package flux

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func testClaims(capabilities ...string) CredentialClaims {
	return CredentialClaims{
		Subject:      "server-1",
		Capabilities: capabilities,
		ProtocolMin:  1,
		ProtocolMax:  1,
		ExpiresAt:    math.MaxInt64,
	}
}

func testHello(capabilities ...string) *v1.Hello {
	return &v1.Hello{
		ServerId:           "server-1",
		SentinelVersion:    "main",
		ProtocolMin:        1,
		ProtocolMax:        1,
		Capabilities:       capabilities,
		BootId:             "boot-1",
		TrustBundleVersion: 1,
	}
}

func TestSelectsProtocolAndCapabilitiesForValidHello(t *testing.T) {
	negotiated, err := Negotiate(
		testClaims(protocol.CapabilitySystemPing, protocol.CapabilityCorrosionReconcile),
		testHello(protocol.CapabilitySystemPing, protocol.CapabilityCorrosionReconcile),
	)
	if err != nil {
		t.Fatal(err)
	}
	if negotiated.ProtocolVersion != 1 ||
		!slices.Equal(negotiated.Capabilities, []string{protocol.CapabilitySystemPing, protocol.CapabilityCorrosionReconcile}) {
		t.Fatalf("%+v", negotiated)
	}
}

func TestAcceptsAHelloWithUnknownOrUngrantedCapabilitiesWithoutGrantingThem(t *testing.T) {
	hello := testHello(protocol.CapabilitySystemPing, protocol.CapabilityLogsRead, "future.capability.v7")
	hello.SentinelVersion = "9.9.9"
	negotiated, err := Negotiate(testClaims(protocol.CapabilitySystemPing), hello)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(negotiated.Capabilities, []string{protocol.CapabilitySystemPing}) {
		t.Fatalf("%v", negotiated.Capabilities)
	}

	registry := NewConnectionRegistry()
	registry.Insert("server-1", "connection-1", NewOutbound(1), negotiated.ProtocolVersion, negotiated.Capabilities)
	_, err = registry.Dispatch(context.Background(), "server-1", &v1.Command{
		CommandId:   "logs-1",
		CommandType: protocol.CapabilityLogsRead,
	}, time.Second)
	if !errors.Is(err, DispatchUnsupported) {
		t.Fatal(err)
	}
}

func TestStillRefusesAHelloWithAnInvalidIdentityOrProtocol(t *testing.T) {
	claims := testClaims(protocol.CapabilitySystemPing)
	for name, change := range map[string]func(*v1.Hello){
		"no version":       func(h *v1.Hello) { h.SentinelVersion = "" },
		"another server":   func(h *v1.Hello) { h.ServerId = "server-2" },
		"another protocol": func(h *v1.Hello) { h.ProtocolMin, h.ProtocolMax = 2, 2 },
		"long boot ID":     func(h *v1.Hello) { h.BootId = string(make([]byte, 129)) },
	} {
		hello := testHello(protocol.CapabilitySystemPing)
		change(hello)
		if _, err := Negotiate(claims, hello); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func assertNegotiates(t *testing.T, capability string) {
	t.Helper()
	hello := testHello(capability)
	hello.TrustBundleVersion = 2
	negotiated, err := Negotiate(testClaims(capability), hello)
	if err != nil || !slices.Equal(negotiated.Capabilities, []string{capability}) {
		t.Fatalf("%v %v", negotiated.Capabilities, err)
	}
	ungranted, err := Negotiate(testClaims(), proto.Clone(hello).(*v1.Hello))
	if err != nil || len(ungranted.Capabilities) != 0 {
		t.Fatalf("%v %v", ungranted.Capabilities, err)
	}
}

func TestNegotiatesTheTrustBundleUpdateCapabilityWhenGranted(t *testing.T) {
	assertNegotiates(t, protocol.CapabilityTrustBundleUpdate)
}

func TestNegotiatesTheIngressReconcileCapabilityWhenGranted(t *testing.T) {
	assertNegotiates(t, protocol.CapabilityIngressReconcile)
}

func TestNegotiatesTheContainerLogsCapabilityWhenGranted(t *testing.T) {
	assertNegotiates(t, protocol.CapabilityContainerLogs)
}

func TestSupportsEveryCapabilityOfTheRustFlux(t *testing.T) {
	if len(supportedCapabilities) != 15+21+18+10+4+10+2 {
		t.Fatalf("%d capabilities", len(supportedCapabilities))
	}
}

func TestNegotiatesTheDatabaseImportHostFileCapabilityWhenGranted(t *testing.T) {
	assertNegotiates(t, protocol.CapabilityDatabaseImportHostFile)
}
