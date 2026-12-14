package flux

import (
	"errors"
	"log/slog"
	"slices"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	maxHelloFieldBytes   = 128
	maxHelloCapabilities = 256
)

// Negotiated is the protocol version and the capabilities of a connection.
type Negotiated struct {
	ProtocolVersion uint32
	Capabilities    []string
}

var (
	errInvalidIdentity  = errors.New("invalid identity")
	errProtocolMismatch = errors.New("protocol mismatch")
)

// supportedCapabilities are the capabilities that this Flux forwards, in
// the order of the accepted list.
var supportedCapabilities = slices.Concat(
	[]string{
		protocol.CapabilitySystemPing,
		protocol.CapabilitySystemInfo,
		protocol.CapabilityContainerList,
		protocol.CapabilityWorkloadDeploy,
		protocol.CapabilityWorkloadResources,
		protocol.CapabilityWorkloadLifecycle,
		protocol.CapabilityWorkloadHealthcheck,
		protocol.CapabilityWorkloadSecrets,
		protocol.CapabilityWorkloadSecretsOwner,
		protocol.CapabilityWorkloadRollingDeploy,
		protocol.CapabilityWorkloadInstances,
		protocol.CapabilityLogsRead,
		protocol.CapabilityContainerLogs,
		protocol.CapabilityTrustBundleUpdate,
		protocol.CapabilityWorkloadReconcile,
	},
	protocol.NetworkCapabilities[:],
	protocol.BuildCapabilities[:],
	protocol.VolumeCapabilities[:],
	protocol.DatabaseCapabilities[:],
	protocol.StackCapabilities[:],
	protocol.ExecCapabilities[:],
)

// Negotiate checks the Hello of a Sentinel against its credential and picks
// the protocol version and the capabilities of the connection.
func Negotiate(claims CredentialClaims, hello *v1.Hello) (Negotiated, error) {
	if hello.ServerId == "" ||
		hello.ServerId != claims.Subject ||
		hello.SentinelVersion == "" ||
		len(hello.SentinelVersion) > maxHelloFieldBytes ||
		hello.BootId == "" ||
		len(hello.BootId) > maxHelloFieldBytes ||
		len(hello.Capabilities) > maxHelloCapabilities {
		return Negotiated{}, errInvalidIdentity
	}
	credentialProtocol, ok := protocol.SelectProtocol(claims.ProtocolMin, claims.ProtocolMax, hello.ProtocolMin, hello.ProtocolMax)
	if !ok {
		return Negotiated{}, errProtocolMismatch
	}
	protocolVersion, ok := protocol.SelectProtocol(protocol.ProtocolMin, protocol.ProtocolMax, credentialProtocol, credentialProtocol)
	if !ok {
		return Negotiated{}, errProtocolMismatch
	}
	capabilities := protocol.IntersectCapabilities(claims.Capabilities, hello.Capabilities, supportedCapabilities)
	// A newer Sentinel may advertise capabilities that this credential does not
	// grant or that this Flux does not know yet. They are left out of the
	// accepted set instead of refusing the connection.
	var ignored []string
	for _, capability := range hello.Capabilities {
		if !slices.Contains(capabilities, capability) {
			ignored = append(ignored, capability)
		}
	}
	if len(ignored) > 0 {
		slog.Info("Flux ignored capabilities that are not granted or not supported",
			"server_id", hello.ServerId, "ignored", ignored)
	}
	return Negotiated{ProtocolVersion: protocolVersion, Capabilities: capabilities}, nil
}
