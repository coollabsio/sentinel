package flux

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestCoolifyDrivenEndpointReconcileRouteIsRemoved(t *testing.T) {
	api := newTestAPI(t)
	response := api.post("/v1/commands/discovery.corrosion.endpoints.reconcile", internalSecret, object{
		"server_id": "server-1", "command_id": "endpoint-1", "owner_node_ip": "10.240.0.2", "endpoints": []any{},
	})
	assertStatus(t, response, http.StatusNotFound)
	if len(response.body) != 0 {
		t.Fatalf("unexpected body %q", response.body)
	}
}

func TestCorrosionReconcileRouteForwardsTheNodeDnsName(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityCorrosionReconcile)
	responses := api.postAsync("/v1/commands/discovery.corrosion.reconcile", object{
		"server_id": "server-1", "command_id": "corrosion-1", "version": "v1.0.0", "cluster_id": "cluster-one",
		"bind_address": "10.240.0.2", "peers": []string{"10.240.0.3:8787"}, "node_dns_name": "worker-1",
	})

	command := receiveCommand(t, outbound, responses)
	payload := command.GetCorrosionReconcile()
	if payload.GetNodeDnsName() != "worker-1" || payload.GetBindAddress() != "10.240.0.2" {
		t.Fatalf("unexpected payload %v", payload)
	}
	alive := uint64(1)
	result := succeeded(command, 1_700_000_000_000)
	result.Payload = &v1.CommandResult_CorrosionReconcile{CorrosionReconcile: &v1.CorrosionReconcileResult{
		State: &v1.CorrosionInspectResult{
			Version: "v1.0.0", MemberState: "joining", AliveMemberCount: &alive,
		},
		Changed: true,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{
		"command_id": "corrosion-1", "observed_at_unix_ms": `+strconv.Itoa(1_700_000_000_000)+`,
		"version": "v1.0.0", "member_state": "joining", "endpoint_count": 0,
		"last_convergence_unix_seconds": null, "alive_member_count": 1, "changed": true
	}`)
}

func TestCorrosionReconcileRouteRequiresTheNodeDnsName(t *testing.T) {
	api := newTestAPI(t)
	response := api.post("/v1/commands/discovery.corrosion.reconcile", internalSecret, object{
		"server_id": "server-1", "command_id": "corrosion-1", "version": "v1.0.0",
		"cluster_id": "cluster-one", "bind_address": "10.240.0.2",
	})
	assertStatus(t, response, http.StatusUnprocessableEntity)
}

func TestFirewallReconcileRoutePassesStackRulesAndPublishedPortsToSentinel(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityFirewallReconcile)
	responses := api.postAsync("/v1/commands/network.firewall.reconcile", object{
		"server_id": "server-1", "command_id": "firewall-1", "revision": 4, "wireguard_port": 51820,
		"cluster_cidr": "10.240.0.0/24", "local_node_ip": "10.240.0.2", "wireguard_interface": "coolify0",
		"workload_cidrs": []string{"100.64.0.0/24"},
		"stack_rules":    []object{{"source_ip": "100.64.0.2", "destination_ip": "100.64.0.3"}},
		"published_ports": []object{
			{"protocol": "tcp", "host_port": 22222, "destination_ip": "100.64.0.3", "container_port": 22, "source_cidrs": []string{"203.0.113.0/24"}},
			{"protocol": "udp", "host_port": 5353, "destination_ip": "100.64.0.2", "container_port": 5353},
		},
	})

	firewall := receiveCommand(t, outbound, responses).GetFirewallReconcile()
	assertProtoSlice(t, firewall.GetStackRules(), []*v1.FirewallStackRule{{SourceIp: "100.64.0.2", DestinationIp: "100.64.0.3"}})
	assertProtoSlice(t, firewall.GetPublishedPorts(), []*v1.FirewallPublishedPort{
		{Protocol: "tcp", HostPort: 22222, DestinationIp: "100.64.0.3", ContainerPort: 22, SourceCidrs: []string{"203.0.113.0/24"}},
		{Protocol: "udp", HostPort: 5353, DestinationIp: "100.64.0.2", ContainerPort: 5353},
	})
}
