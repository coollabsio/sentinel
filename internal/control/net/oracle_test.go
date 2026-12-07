package net

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// TestRenderingMatchesTheRustOracle runs testdata/cases.json through the Go
// renders and parsers and compares each outcome with
// testdata/oracle-results.json, which the Rust functions produced
// (docs/go-port/oracles.md). A firewall or WireGuard render must match byte for
// byte: its hash is compared with the hash a Rust Sentinel stored.
func TestRenderingMatchesTheRustOracle(t *testing.T) {
	var cases []struct {
		Kind  string          `json:"kind"`
		Input json.RawMessage `json:"input"`
	}
	var expected []json.RawMessage
	readJSON(t, "testdata/cases.json", &cases)
	readJSON(t, "testdata/oracle-results.json", &expected)
	if len(cases) != len(expected) {
		t.Fatalf("%d cases, %d oracle results", len(cases), len(expected))
	}
	for index, c := range cases {
		got := canonical(t, runOracleCase(t, c.Kind, c.Input))
		want := canonical(t, expected[index])
		if !reflect.DeepEqual(got, want) {
			t.Errorf("case %d (%s) %s\n go:   %v\n rust: %v", index, c.Kind, c.Input, got, want)
		}
	}
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(contents, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// canonical decodes value through JSON, so a Go outcome and a Rust outcome
// compare as the same JSON tree.
func canonical(t *testing.T, value any) any {
	t.Helper()
	raw, ok := value.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(value); err != nil {
			t.Fatal(err)
		}
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	return tree
}

func outcome(value any, err error) map[string]any {
	if err != nil {
		return map[string]any{"err": err.Error()}
	}
	return map[string]any{"ok": value}
}

func list(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func runOracleCase(t *testing.T, kind string, raw json.RawMessage) any {
	t.Helper()
	decode := func(into any) {
		t.Helper()
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	message := func(data []byte, into proto.Message) {
		t.Helper()
		if err := protojson.Unmarshal(data, into); err != nil {
			t.Fatal(err)
		}
	}
	var text string
	switch kind {
	case "firewall":
		request := &controlv1.FirewallReconcileRequest{}
		message(raw, request)
		return outcome(renderFirewall(request))
	case "wireguard":
		var input struct {
			Request    json.RawMessage `json:"request"`
			PrivateKey string          `json:"private_key"`
		}
		decode(&input)
		request := &controlv1.WireguardReconcileRequest{}
		message(input.Request, request)
		return outcome(renderWireguard(request, input.PrivateKey))
	case "corrosion":
		request := &controlv1.CorrosionReconcileRequest{}
		message(raw, request)
		return outcome(renderCorrosion(request))
	case "dns_unit":
		decode(&text)
		return outcome(corrosionDNSUnit(text))
	case "cluster_id":
		decode(&text)
		return outcome(corrosionClusterID(text))
	case "local_ports":
		var input struct {
			Ports []struct {
				Protocol      string   `json:"protocol"`
				HostPort      uint32   `json:"host_port"`
				ContainerIP   string   `json:"container_ip"`
				ContainerPort uint32   `json:"container_port"`
				SourceCIDRs   []string `json:"source_cidrs"`
				NetworkSubnet string   `json:"network_subnet"`
			} `json:"ports"`
			Mesh []string `json:"mesh"`
		}
		decode(&input)
		ports := make([]control.LocalPort, 0, len(input.Ports))
		for _, port := range input.Ports {
			ports = append(ports, control.LocalPort(port))
		}
		var mesh *localPortsMesh
		if len(input.Mesh) == 2 {
			mesh = &localPortsMesh{iface: input.Mesh[0], clusterCIDR: input.Mesh[1]}
		}
		return outcome(renderLocalPorts(ports, mesh), nil)
	case "transaction":
		var input struct {
			Snapshot string `json:"snapshot"`
			Inet     bool   `json:"inet"`
			Bridge   bool   `json:"bridge"`
		}
		decode(&input)
		return outcome(nftTransaction(input.Snapshot, input.Inet, input.Bridge), nil)
	case "reverse_zones":
		var input struct {
			Address  string   `json:"address"`
			Peers    []string `json:"peers"`
			Workload []string `json:"workload"`
		}
		decode(&input)
		return outcome(list(discoveryReverseZones(input.Address, input.Peers, input.Workload)), nil)
	case "resolver":
		var input struct {
			Interface string   `json:"interface"`
			Address   string   `json:"address"`
			Zones     []string `json:"zones"`
		}
		decode(&input)
		return outcome(discoveryResolverCommands(input.Interface, input.Address, input.Zones))
	case "snapshot":
		decode(&text)
		firewall := parseFirewallSnapshot(text)
		if firewall == nil {
			return outcome(nil, nil)
		}
		return outcome(map[string]any{"interface": firewall.wireguardInterface, "workload_cidrs": list(firewall.workloadCIDRs)}, nil)
	case "wg_config":
		decode(&text)
		address, peers, err := parseWireguardConfig(text)
		return outcome([]any{address, list(peers)}, err)
	case "stale":
		var input struct {
			Listing     string `json:"listing"`
			Protocol    string `json:"protocol"`
			Destination string `json:"destination"`
		}
		decode(&input)
		entries := [][]string{}
		for _, entry := range stalePortEntries(input.Listing, input.Protocol, input.Destination) {
			entries = append(entries, []string{entry.source, entry.destination, entry.sourcePort, entry.destinationPort})
		}
		return outcome(entries, nil)
	case "alive":
		var input struct {
			Output  string `json:"output"`
			Cluster uint16 `json:"cluster"`
		}
		decode(&input)
		return outcome(corrosionAliveMemberCount([]byte(input.Output), input.Cluster), nil)
	case "dump":
		decode(&text)
		state, err := parseWireguardDump("coolify0", []byte(text))
		if err != nil {
			return outcome(nil, err)
		}
		peers := []any{}
		for _, peer := range state.GetPeers() {
			peers = append(peers, map[string]any{
				"allowed_ips":                   list(peer.GetAllowedIps()),
				"endpoint":                      peer.GetEndpoint(),
				"latest_handshake_unix_seconds": peer.GetLatestHandshakeUnixSeconds(),
				"public_key":                    peer.GetPublicKey(),
			})
		}
		return outcome(map[string]any{
			"applied_revision":   state.GetAppliedRevision(),
			"configuration_hash": state.GetConfigurationHash(),
			"drifted":            state.GetDrifted(),
			"interface":          state.GetInterface(),
			"listen_port":        state.GetListenPort(),
			"peers":              peers,
			"public_key":         state.GetPublicKey(),
		}, nil)
	}
	t.Fatalf("unknown case kind %s", kind)
	return nil
}
