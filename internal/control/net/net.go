// Package net is the cluster network of a Node: WireGuard, the nftables
// firewall and the local rules of published ports, Corrosion and the
// discovery DNS resolver, the boot restore of that network, cluster leave,
// and the publisher of this Node's discovery endpoints.
package net

import (
	"context"
	"sync"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// unit is the network unit of one Sentinel process.
type unit struct {
	node *control.Node
	root string
	// publisher serializes endpoint publishing with cluster leave, so a
	// publish cannot create rows again after leave withdrew them.
	publisher sync.Mutex
	// draining are the containers that are about to stop or be removed.
	drainMu  sync.Mutex
	draining map[string]bool
	// appliedLocalPorts is the last loaded table of the local rules. A
	// restart renders and loads it again, also after a reboot.
	localPortsMu      sync.Mutex
	appliedLocalPorts *string
}

// New builds the network unit for node and fills the ports it owns:
// DrainEndpoint, ApplyLocalPorts, RestoreNetwork and ClusterMesh.
func New(node *control.Node) control.Features {
	u := newUnit(node)
	node.Ports.DrainEndpoint = u.drainEndpoint
	node.Ports.ApplyLocalPorts = u.applyLocalPorts
	node.Ports.RestoreNetwork = u.restoreNetwork
	node.Ports.ClusterMesh = u.clusterMesh
	return control.Features{
		Handlers: u.handlers(),
		Services: []func(ctx context.Context){u.runPublisher},
	}
}

func newUnit(node *control.Node) *unit {
	return &unit{node: node, root: node.Root, draining: map[string]bool{}}
}

// applyLocalPorts sets the local rules of the published ports (decision
// 0037 of Coolify).
func (u *unit) applyLocalPorts(ports []control.LocalPort) error {
	rendered := renderLocalPorts(ports, readLocalPortsMesh(u.root))
	u.localPortsMu.Lock()
	defer u.localPortsMu.Unlock()
	if u.appliedLocalPorts != nil && *u.appliedLocalPorts == rendered && (rendered == "" || localPortsLoaded(u.root)) {
		return nil
	}
	if err := loadLocalPorts(u.root, rendered); err != nil {
		return err
	}
	if isHost(u.root) {
		destinations := make([]portDestination, 0, len(ports))
		for _, port := range ports {
			destinations = append(destinations, portDestination{port.Protocol, port.HostPort, port.ContainerIP})
		}
		clearStalePortEntries(destinations)
	}
	u.appliedLocalPorts = &rendered
	return nil
}

// noPayloadCheck is a Validate for a command whose payload has nothing to
// validate.
func noPayloadCheck[T any](get func(*controlv1.Command) *T) func(*controlv1.Command) error {
	return func(cmd *controlv1.Command) error {
		if get(cmd) == nil {
			return control.ErrWrongPayload
		}
		return nil
	}
}

// validated is a Validate that runs check on the payload.
func validated[T any](get func(*controlv1.Command) *T, check func(*T) error) func(*controlv1.Command) error {
	return func(cmd *controlv1.Command) error {
		request := get(cmd)
		if request == nil {
			return control.ErrWrongPayload
		}
		return check(request)
	}
}

func (u *unit) handlers() []control.Handler {
	return []control.Handler{
		{
			Type:        protocol.CapabilityClusterLeave,
			Journaled:   true,
			Validate:    validated((*controlv1.Command).GetClusterLeave, validateClusterLeave),
			FailureCode: "cluster_leave_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				left, err := u.leaveCluster(cmd.GetClusterLeave())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_ClusterLeave{ClusterLeave: left}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityWireguardKeyEnsure,
			Journaled: true,
			Validate: validated((*controlv1.Command).GetWireguardKeyEnsure, func(request *controlv1.WireguardKeyEnsureRequest) error {
				return validateInterface(request.GetInterface())
			}),
			FailureCode: "wireguard_key_ensure_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				publicKey, err := ensureKey(u.root, cmd.GetWireguardKeyEnsure().GetInterface())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_WireguardKeyEnsure{WireguardKeyEnsure: &controlv1.WireguardKeyEnsureResult{PublicKey: publicKey}}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityWireguardInspect,
			Journaled: true,
			Validate: validated((*controlv1.Command).GetWireguardInspect, func(request *controlv1.WireguardInspectRequest) error {
				return validateInterface(request.GetInterface())
			}),
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				request := cmd.GetWireguardInspect()
				result.Payload = &controlv1.CommandResult_WireguardInspect{WireguardInspect: inspectWireguard(
					u.root, request.GetInterface(), request.GetExpectedRevision(), request.GetExpectedHash())}
				return nil
			},
		},
		{
			Type:        protocol.CapabilityWireguardReconcile,
			Journaled:   true,
			Validate:    validated((*controlv1.Command).GetWireguardReconcile, validateWireguard),
			FailureCode: "wireguard_reconcile_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				reconciled, err := reconcileWireguard(u.root, cmd.GetWireguardReconcile())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_WireguardReconcile{WireguardReconcile: reconciled}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityFirewallInspect,
			Journaled: true,
			Validate:  noPayloadCheck((*controlv1.Command).GetFirewallInspect),
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				request := cmd.GetFirewallInspect()
				result.Payload = &controlv1.CommandResult_FirewallInspect{FirewallInspect: inspectFirewall(
					u.root, request.GetExpectedRevision(), request.GetExpectedHash())}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityFirewallReconcile,
			Journaled: true,
			Validate: validated((*controlv1.Command).GetFirewallReconcile, func(request *controlv1.FirewallReconcileRequest) error {
				_, err := renderFirewall(request)
				return err
			}),
			FailureCode: "firewall_reconcile_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				reconciled, err := reconcileFirewall(u, cmd.GetFirewallReconcile())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_FirewallReconcile{FirewallReconcile: reconciled}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityCorrosionInspect,
			Journaled: true,
			Validate:  noPayloadCheck((*controlv1.Command).GetCorrosionInspect),
			Run: func(_ context.Context, _ *controlv1.Command, result *controlv1.CommandResult) error {
				result.Payload = &controlv1.CommandResult_CorrosionInspect{CorrosionInspect: inspectCorrosion(u.root)}
				return nil
			},
		},
		{
			Type:      protocol.CapabilityCorrosionReconcile,
			Journaled: true,
			Validate: validated((*controlv1.Command).GetCorrosionReconcile, func(request *controlv1.CorrosionReconcileRequest) error {
				_, err := renderCorrosion(request)
				return err
			}),
			FailureCode: "corrosion_reconcile_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				reconciled, err := reconcileCorrosion(u.root, cmd.GetCorrosionReconcile())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_CorrosionReconcile{CorrosionReconcile: reconciled}
				return nil
			},
		},
	}
}
