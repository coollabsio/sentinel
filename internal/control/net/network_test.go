package net

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const wireguardConfig = "[Interface]\nAddress = 10.240.0.2/32\nListenPort = 51820\nPrivateKey = private-secret\n\n[Peer]\nPublicKey = peer-a\nEndpoint = 192.0.2.3:51820\nAllowedIPs = 10.240.0.3/32, 100.64.1.0/24\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = peer-b\nEndpoint = 192.0.2.4:51820\nAllowedIPs = 10.240.0.4/32\nPersistentKeepalive = 25\n\n"

// fakeIngressUnit is the ingress unit as the network unit sees it: enabled
// while its state file exists, and removed with the files Rust's
// ingress::remove deletes.
type fakeIngressUnit struct {
	root string
	mu   sync.Mutex
}

const fakeIngressUnitText = "[Unit]\nDescription=Coolify ingress\n[Service]\nRestart=always\n"

func (f *fakeIngressUnit) Lock() func() { f.mu.Lock(); return f.mu.Unlock }
func (f *fakeIngressUnit) Enabled() bool {
	return exists(host.StatePath(f.root, "ingress.state"))
}
func (f *fakeIngressUnit) Unit() string { return fakeIngressUnitText }
func (f *fakeIngressUnit) Remove() error {
	for _, path := range []string{
		filepath.Join(f.root, host.IngressUnitFile),
		filepath.Join(f.root, "etc/coolify-ingress/caddy.json"),
		filepath.Join(f.root, "etc/coolify-ingress/caddy.json.tmp"),
		host.StatePath(f.root, "ingress.state"),
	} {
		if err := removeFile(path); err != nil {
			return err
		}
	}
	_ = os.Remove(filepath.Join(f.root, "etc/coolify-ingress"))
	return nil
}

// testUnit is the network unit of a node at root, with the fake ingress.
func testUnit(root string) *unit {
	node := control.NewNode(root, "podman", "dev", nil)
	node.Ports.Ingress = &fakeIngressUnit{root: root}
	return newUnit(node)
}

func writeFile(t *testing.T, root, relative, contents string) {
	t.Helper()
	path := filepath.Join(root, relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func mustRender(t *testing.T, request *controlv1.FirewallReconcileRequest) string {
	t.Helper()
	rendered, err := renderFirewall(request)
	if err != nil {
		t.Fatal(err)
	}
	return rendered
}

func firewallRequest() *controlv1.FirewallReconcileRequest {
	return &controlv1.FirewallReconcileRequest{
		Revision:           3,
		WireguardPort:      51820,
		ClusterCidr:        "10.240.0.0/24",
		LocalNodeIp:        "10.240.0.2",
		WireguardInterface: "coolify0",
		WorkloadCidrs:      []string{"100.64.1.0/24", "100.64.0.0/24"},
	}
}

func wireguardRequest(revision uint64, probe string) *controlv1.WireguardReconcileRequest {
	return &controlv1.WireguardReconcileRequest{
		Interface:  "coolify0",
		Address:    "10.240.0.2/32",
		ListenPort: 51820,
		Revision:   revision,
		Peers: []*controlv1.WireguardPeer{{
			PublicKey:                  "peer-public",
			Endpoint:                   "192.0.2.2:51820",
			AllowedIps:                 []string{"10.240.0.3/32"},
			PersistentKeepaliveSeconds: 25,
		}},
		FluxProbeHost: probe,
	}
}

func publishedPortOf(protocol string, hostPort uint32, destination string, containerPort uint32, sources ...string) *controlv1.FirewallPublishedPort {
	return &controlv1.FirewallPublishedPort{
		Protocol:      protocol,
		HostPort:      hostPort,
		DestinationIp: destination,
		ContainerPort: containerPort,
		SourceCidrs:   sources,
	}
}

func corrosionRequest(clusterID string, peers ...string) *controlv1.CorrosionReconcileRequest {
	return &controlv1.CorrosionReconcileRequest{
		Version:     CorrosionVersion,
		ClusterId:   clusterID,
		BindAddress: "10.240.0.2",
		Peers:       peers,
		NodeDnsName: "worker-1",
	}
}

// appliedRoot writes the files a fully applied cluster network leaves.
func appliedRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "etc/wireguard/coolify0.conf", wireguardConfig)
	writeFile(t, root, "var/lib/coolify/network/coolify0.state", "7 hash\n")
	writeFile(t, root, "var/lib/coolify/network/firewall.state", "3 hash\n")
	writeFile(t, root, "var/lib/coolify/network/firewall.last-good.nft", mustRender(t, firewallRequest()))
	writeFile(t, root, "etc/corrosion/config.toml", "config")
	writeFile(t, root, ownerFile, "10.240.0.2\n")
	writeFile(t, root, "etc/systemd/system/corrosion.service", corrosionUnit)
	dnsUnit, _ := corrosionDNSUnit("10.240.0.2")
	writeFile(t, root, "etc/systemd/system/coolify-discovery-dns.service", dnsUnit)
	return root
}

func live(linksUp []string, tables, corrosionActive bool) liveNetwork {
	return liveNetwork{linksUp: linksUp, inetTableExists: tables, bridgeTableExists: tables, corrosionActive: corrosionActive}
}

func uid(value uint32) *uint32 { return &value }

func TestRendersDeterministicFullMeshWithoutPeerSecrets(t *testing.T) {
	request := wireguardRequest(1, "10.240.0.1")
	request.Peers[0].PublicKey = "b"
	rendered, err := renderWireguard(request, "private")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered, "Address = 10.240.0.2/32") || !strings.Contains(rendered, "AllowedIPs = 10.240.0.3/32") {
		t.Fatalf("rendered:\n%s", rendered)
	}
	if strings.Contains(rendered, "PrivateKey = b") {
		t.Fatal("a peer key became the private key")
	}
}

func TestFirewallOutputIsScopedToTheCoolifyTable(t *testing.T) {
	rendered := mustRender(t, &controlv1.FirewallReconcileRequest{
		Revision:      1,
		WireguardPort: 51820,
		ClusterCidr:   "10.240.0.0/24",
		LocalNodeIp:   "10.240.0.2",
		Rules: []*controlv1.FirewallRule{
			{SourceIp: "100.64.0.2", DestinationIp: "100.64.1.2", Protocol: "tcp", Port: 5432},
			{SourceIp: "10.240.0.2", DestinationIp: "100.64.1.3", Protocol: "icmp"},
		},
		IngressRules:       []*controlv1.FirewallIngressRule{{DestinationIp: "100.64.1.2", Protocol: "tcp", Port: 8080}},
		WireguardInterface: "coolify0",
		WorkloadCidrs:      []string{"100.64.0.0/24", "100.64.1.0/24"},
		FluxProbeHost:      "10.240.0.1",
	})
	contains := func(text, part string, want bool) {
		t.Helper()
		if strings.Contains(text, part) != want {
			t.Fatalf("contains %q = %v, want %v", part, !want, want)
		}
	}
	contains(rendered, "table inet coolify_cluster", true)
	_, bridge, found := strings.Cut(rendered, "table bridge coolify_cluster_bridge")
	if !found {
		t.Fatal("the same-Node bridge policy must be rendered")
	}
	contains(bridge, "ip saddr 100.64.0.2 ip daddr 100.64.1.2 tcp dport 5432 accept", true)
	contains(bridge, "ip saddr @workload_networks ip daddr @workload_networks drop", true)
	contains(bridge, "ip saddr 10.240.0.2 ip daddr 100.64.1.3 ip protocol icmp accept", false)
	for _, part := range []string{"flush ruleset", "delete table", "ip saddr @workload_networks ip daddr @workload_networks ip protocol icmp accept",
		"ip saddr 10.240.0.0/24 tcp dport 8080 accept", "ip daddr 10.240.0.0/24 ip protocol icmp accept"} {
		contains(rendered, part, false)
	}
	for _, part := range []string{
		"ip saddr @workload_networks ip daddr @workload_networks drop",
		"ip saddr 10.240.0.2 ip daddr 100.64.1.3 ip protocol icmp accept",
		"ip daddr 100.64.1.3 ip protocol icmp accept",
		"ip saddr 100.64.0.2 ip daddr 100.64.1.2 tcp dport 5432 accept",
		"ip saddr != @workload_networks ip daddr 100.64.1.2 tcp dport 8080 accept",
		"ip saddr != @workload_networks ip daddr @workload_networks drop",
		"ip daddr 100.64.1.2 tcp dport 8080 accept",
		"ip saddr 10.240.0.0/24 udp dport 8787 accept",
		"ip saddr 10.240.0.0/24 drop",
		"ip daddr 10.240.0.0/24 udp dport 8787 accept",
		"ip saddr 10.240.0.2 ip daddr 10.240.0.2 tcp dport 8080 accept",
		"ip daddr 10.240.0.2 tcp dport 8080 accept",
		"ip saddr 10.240.0.2 ip daddr 10.240.0.2 udp dport 53 accept",
		"ip saddr 10.240.0.2 ip daddr 10.240.0.2 tcp dport 53 accept",
		"ip daddr 10.240.0.2 udp dport 53 accept",
		"ip daddr 10.240.0.2 tcp dport 53 accept",
		"ip daddr 10.240.0.0/24 drop",
		"chain output { type filter hook output priority -5; policy accept; ct state established,related accept;",
		"ip daddr @workload_networks drop",
		"policy accept",
	} {
		contains(rendered, part, true)
	}
	_, afterOutput, _ := strings.Cut(rendered, "chain output {")
	output, _, _ := strings.Cut(afterOutput, "}")
	firstAccept := strings.Index(output, "ip daddr 10.240.0.0/24 udp dport 8787 accept")
	if firstAccept < 0 {
		t.Fatal("the gossip rule must be rendered")
	}
	for _, drop := range []string{
		"meta skuid 2000000000-2000262143 ip daddr 10.240.0.0/24 drop;",
		"meta skuid 2000000000-2000262143 ip daddr @workload_networks drop;",
	} {
		if at := strings.Index(output, drop); at < 0 || at >= firstAccept {
			t.Fatalf("%q must come before the first accept", drop)
		}
	}
}

func TestAtomicWritesKeepModeAndReplaceContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := host.AtomicWrite(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := host.AtomicWrite(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); got != "second" {
		t.Fatalf("contents = %q", got)
	}
	if got := mode(t, path); got != 0o600 {
		t.Fatalf("mode = %o", got)
	}
}

func TestGeneratesAPrivateKeyWithStrictPermissionsAndReturnsOnlyThePublicKey(t *testing.T) {
	root := t.TempDir()
	wireguard := filepath.Join(root, "wg")
	if err := os.WriteFile(wireguard, []byte("#!/bin/sh\nif [ \"$1\" = genkey ]; then echo private-secret; else cat >/dev/null; echo public-only; fi\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	public, err := ensureKeyWithBinary(root, "coolify0", wireguard)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "etc/coolify/network/coolify0.key")
	if public != "public-only" {
		t.Fatalf("public = %q", public)
	}
	if got := strings.TrimSpace(readFile(t, key)); got != "private-secret" {
		t.Fatalf("key = %q", got)
	}
	if got := mode(t, key); got != 0o600 {
		t.Fatalf("mode = %o", got)
	}
}

func TestWireguardReconciliationIsAtomicAndIdempotent(t *testing.T) {
	root := t.TempDir()
	if err := host.AtomicWrite(filepath.Join(root, "etc/coolify/network/coolify0.key"), []byte("private-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	request := wireguardRequest(7, "")
	reconcile := func(request *controlv1.WireguardReconcileRequest) *controlv1.WireguardReconcileResult {
		t.Helper()
		result, err := reconcileWireguard(root, request)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := reconcile(request)
	second := reconcile(request)
	if !first.Changed || second.Changed {
		t.Fatalf("changed = %v, %v", first.Changed, second.Changed)
	}
	if !first.RollbackCancelled || !second.RollbackCancelled {
		t.Fatal("the rollback must be cancelled")
	}
	if len(first.GetState().GetPeers()) != 1 || len(second.GetState().GetPeers()) != 1 {
		t.Fatal("the state must have one peer")
	}
	if got := mode(t, filepath.Join(root, "etc/wireguard/coolify0.conf")); got != 0o600 {
		t.Fatalf("mode = %o", got)
	}
	if strings.Contains(fmt.Sprint(first), "private-secret") {
		t.Fatal("the result exposes the private key")
	}

	// A new revision with the same peers keeps the link and records the
	// revision.
	next := wireguardRequest(8, "")
	third := reconcile(next)
	if third.Changed || third.GetState().GetAppliedRevision() != 8 {
		t.Fatalf("third = %v", third)
	}
	if state, _ := readAppliedState(root, "coolify0"); state.revision != 8 {
		t.Fatalf("applied revision = %d", state.revision)
	}

	// A changed peer set applies the new configuration.
	changed := wireguardRequest(9, "")
	changed.Peers[0].AllowedIps = append(changed.Peers[0].AllowedIps, "100.64.1.0/24")
	if !reconcile(changed).Changed {
		t.Fatal("a changed peer set must apply")
	}

	// A configuration file edited on the host is rewritten even with the
	// same peers.
	edited := wireguardRequest(10, "")
	edited.Peers[0].AllowedIps = changed.Peers[0].AllowedIps
	writeFile(t, root, "etc/wireguard/coolify0.conf", "[Interface]\n")
	if !reconcile(edited).Changed {
		t.Fatal("an edited configuration must be rewritten")
	}
}

func TestWireguardStageKeepsAValidWgQuickFilename(t *testing.T) {
	if got := stagedWireguardPath("/", "coolify0"); got != "/etc/wireguard/.coolify-stage/coolify0.conf" {
		t.Fatalf("staged = %s", got)
	}
}

func TestWireguardHealthRequiresTheCompleteExpectedPeerState(t *testing.T) {
	request := wireguardRequest(7, "192.0.2.1")
	observed := &controlv1.WireguardInspectResult{
		Interface:  "coolify0",
		PublicKey:  "local-public",
		ListenPort: 51820,
		Peers: []*controlv1.WireguardPeerState{{
			PublicKey:  "peer-public",
			Endpoint:   "192.0.2.2:51820",
			AllowedIps: []string{"10.240.0.3/32"},
		}},
	}
	if !wireguardStateMatches(request, observed) {
		t.Fatal("the complete state must match")
	}
	observed.Peers[0].AllowedIps = []string{"10.240.0.99/32"}
	if wireguardStateMatches(request, observed) {
		t.Fatal("other allowed IPs must not match")
	}
	observed.Peers[0].AllowedIps = []string{"10.240.0.3/32"}
	observed.ListenPort = 51821
	if wireguardStateMatches(request, observed) {
		t.Fatal("another listen port must not match")
	}
	observed.ListenPort = 51820
	observed.Peers = nil
	if wireguardStateMatches(request, observed) {
		t.Fatal("missing peers must not match")
	}
}

func TestDiscoveryResolverConfigurationTracksARecreatedWireguardLink(t *testing.T) {
	zones := discoveryReverseZones("10.0.0.130/32", []string{"10.0.0.129/32", "10.0.0.131/32", "100.64.1.0/24"}, nil)
	commands, err := discoveryResolverCommands("mesh0", "10.0.0.130/32", zones)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"dns", "mesh0", "10.0.0.130"},
		{"domain", "mesh0", "~coolify.internal", "~1.64.100.in-addr.arpa", "~129.0.0.10.in-addr.arpa", "~130.0.0.10.in-addr.arpa", "~131.0.0.10.in-addr.arpa"},
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands = %q", commands)
	}
}

func TestTransientRollbacksAreStartedSynchronously(t *testing.T) {
	got := rollbackStartArguments("coolify-network-rollback-mesh0.service")
	if !slices.Equal(got, []string{"start", "--wait", "coolify-network-rollback-mesh0.service"}) {
		t.Fatalf("arguments = %q", got)
	}
}

func TestABuildProcessCannotReachTheMeshOrTheWorkloads(t *testing.T) {
	rendered := mustRender(t, firewallRequest())
	workloadCIDRs := []string{"100.64.0.0/24", "100.64.1.0/24"}
	localNodeIP := firewallRequest().GetLocalNodeIp()
	output := func(skuid *uint32, daddr, protocol string, dport uint32) string {
		return evaluateChain(t, rendered, "output", workloadCIDRs, packet{
			oifname: "coolify0", saddr: localNodeIP, daddr: daddr, protocol: protocol, dport: dport, skuid: skuid,
		})
	}
	build := uid(host.BuildUIDBase + 1_000)
	// The Corrosion API, discovery DNS, gossip, and a workload.
	for _, target := range []struct {
		daddr, protocol string
		dport           uint32
	}{{localNodeIP, "tcp", 8080}, {localNodeIP, "udp", 53}, {"10.240.0.3", "udp", 8787}, {"100.64.1.2", "tcp", 5432}} {
		if got := output(build, target.daddr, target.protocol, target.dport); got != "drop" {
			t.Fatalf("%s:%d = %s", target.daddr, target.dport, got)
		}
	}
	// Sentinel and the other host processes keep their access.
	if got := output(uid(0), localNodeIP, "tcp", 8080); got != "accept" {
		t.Fatalf("root = %s", got)
	}
	if got := output(nil, "10.240.0.3", "udp", 8787); got != "accept" {
		t.Fatalf("kernel = %s", got)
	}
	// A build still reaches the internet.
	if got := output(build, "198.51.100.7", "tcp", 443); got != "accept" {
		t.Fatalf("internet = %s", got)
	}
}

func TestStackRulesAllowEveryPortBetweenTwoWorkloadsBeforeTheDrops(t *testing.T) {
	workloadCIDRs := []string{"100.64.0.0/24", "100.64.1.0/24"}
	stackRule := func(source, destination string) *controlv1.FirewallStackRule {
		return &controlv1.FirewallStackRule{SourceIp: source, DestinationIp: destination}
	}
	request := func(rules ...*controlv1.FirewallStackRule) *controlv1.FirewallReconcileRequest {
		r := firewallRequest()
		r.StackRules = rules
		return r
	}
	rendered := mustRender(t, request(stackRule("100.64.1.3", "100.64.0.2"), stackRule("100.64.0.2", "100.64.1.3")))
	newPacket := func(saddr, daddr, protocol string, dport uint32) packet {
		return packet{iifname: "podman1", saddr: saddr, daddr: daddr, protocol: protocol, dport: dport}
	}
	for _, p := range []struct {
		protocol string
		port     uint32
	}{{"tcp", 5432}, {"udp", 9999}, {"icmp", 0}} {
		if got := evaluateChain(t, rendered, "forward", workloadCIDRs, newPacket("100.64.0.2", "100.64.1.3", p.protocol, p.port)); got != "accept" {
			t.Fatalf("%s = %s", p.protocol, got)
		}
	}
	// Only the listed pairs: another workload stays dropped.
	if got := evaluateChain(t, rendered, "forward", workloadCIDRs, newPacket("100.64.0.9", "100.64.1.3", "tcp", 5432)); got != "drop" {
		t.Fatalf("unlisted = %s", got)
	}
	// Same-Node traffic passes the bridge chain, before its drop.
	_, bridge, _ := strings.Cut(rendered, "table bridge")
	allow := strings.Index(bridge, "ip saddr 100.64.0.2 ip daddr 100.64.1.3 accept;")
	if allow < 0 || allow >= strings.Index(bridge, "ip saddr @workload_networks ip daddr @workload_networks drop") {
		t.Fatal("the stack rule must precede the bridge drop")
	}
	if !strings.Contains(bridge, "ip saddr 100.64.1.3 ip daddr 100.64.0.2 accept;") {
		t.Fatal("the reverse stack rule is missing")
	}
	// Workloads never send from the host.
	_, output, _ := strings.Cut(rendered, "chain output")
	output, _, _ = strings.Cut(output, "}\n")
	if strings.Contains(output, "100.64.1.3 ip daddr") {
		t.Fatal("a stack rule leaked into output")
	}
	// Without stack rules the ruleset is unchanged.
	if mustRender(t, request()) != mustRender(t, firewallRequest()) {
		t.Fatal("an empty stack rule list changed the ruleset")
	}
	for _, invalid := range [][]*controlv1.FirewallStackRule{
		{stackRule("100.64.0.2", "100.64.1.3"), stackRule("100.64.0.2", "100.64.1.3")},
		{stackRule("10.240.0.2", "100.64.1.3")},
		{stackRule("100.64.0.2", "192.0.2.1")},
		{stackRule("100.64.0.2", "100.64.1.3 accept")},
		{stackRule("", "100.64.1.3")},
	} {
		if _, err := renderFirewall(request(invalid...)); err == nil {
			t.Fatalf("accepted %v", invalid)
		}
	}
	var many []*controlv1.FirewallStackRule
	for index := 0; index <= 100_000; index++ {
		many = append(many, stackRule("100.64.0.2", fmt.Sprintf("100.64.1.%d", index%256)))
	}
	if _, err := renderFirewall(request(many...)); err == nil {
		t.Fatal("accepted more than 100,000 stack rules")
	}
}

func TestIngressRulesAdmitCaddyOnTheSameAndOnAnotherNode(t *testing.T) {
	workloadCIDRs := []string{"100.64.0.0/24", "100.64.1.0/24"}
	request := func(localNodeIP string) *controlv1.FirewallReconcileRequest {
		r := firewallRequest()
		r.LocalNodeIp = localNodeIP
		r.WorkloadCidrs = slices.Clone(workloadCIDRs)
		// Coolify renders the same cluster-wide ingress rules on every Node.
		r.IngressRules = []*controlv1.FirewallIngressRule{
			{DestinationIp: "100.64.0.5", Protocol: "tcp", Port: 3000},
			{DestinationIp: "100.64.1.7", Protocol: "tcp", Port: 8080},
		}
		return r
	}
	// Node A (10.240.0.2) owns 100.64.0.0/24; Node B (10.240.0.3) owns
	// 100.64.1.0/24.
	nodeA := mustRender(t, request("10.240.0.2"))
	nodeB := mustRender(t, request("10.240.0.3"))
	newPacket := func(iifname, saddr, daddr string, dport uint32) packet {
		return packet{iifname: iifname, saddr: saddr, daddr: daddr, protocol: "tcp", dport: dport}
	}
	expect := func(rendered, chain string, p packet, want string) {
		t.Helper()
		if got := evaluateChain(t, rendered, chain, workloadCIDRs, p); got != want {
			t.Fatalf("%s %+v = %s, want %s", chain, p, got, want)
		}
	}

	// (a) Caddy on Node A reaches its own workload through the bridge.
	expect(nodeA, "output", newPacket("", "100.64.0.1", "100.64.0.5", 3000), "accept")
	reply := packet{iifname: "podman1", saddr: "100.64.0.5", daddr: "100.64.0.1", protocol: "tcp", dport: 40000, established: true}
	expect(nodeA, "input", reply, "accept")

	// (b) Caddy on Node B reaches the workload on Node A over WireGuard.
	remote := newPacket("coolify0", "10.240.0.3", "100.64.0.5", 3000)
	expect(nodeB, "output", remote, "accept")
	expect(nodeA, "forward", remote, "accept")
	remoteReply := packet{iifname: "podman1", saddr: "100.64.0.5", daddr: "10.240.0.3", protocol: "tcp", dport: 40000, established: true}
	expect(nodeA, "forward", remoteReply, "accept")
	remoteReply.iifname = "coolify0"
	expect(nodeB, "input", remoteReply, "accept")
	// And the reverse direction for B's workload.
	toB := newPacket("coolify0", "10.240.0.2", "100.64.1.7", 8080)
	expect(nodeA, "output", toB, "accept")
	expect(nodeB, "forward", toB, "accept")

	// Only the routed port is open.
	for _, p := range []packet{
		newPacket("coolify0", "10.240.0.3", "100.64.0.5", 22),
		newPacket("coolify0", "10.240.0.3", "100.64.0.6", 3000),
		newPacket("eth0", "203.0.113.9", "100.64.0.6", 3000),
	} {
		expect(nodeA, "forward", p, "drop")
	}
	expect(nodeA, "output", newPacket("", "100.64.0.1", "100.64.0.5", 22), "drop")
	expect(nodeB, "output", newPacket("", "10.240.0.3", "100.64.0.6", 3000), "drop")
	// A workload cannot use an ingress rule to reach another workload.
	expect(nodeA, "forward", newPacket("podman1", "100.64.0.9", "100.64.0.5", 3000), "drop")
	// Public clients reach Caddy on port 80: the input policy accepts.
	expect(nodeA, "input", newPacket("eth0", "203.0.113.9", "198.51.100.2", 80), "accept")
}

func TestFirewallReconciliationNeverChangesUnrelatedRules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/nftables.conf", "table inet user_owned {}\n")
	u := testUnit(root)
	request := firewallRequest()
	request.WorkloadCidrs = []string{"100.64.0.0/24"}
	first, err := reconcileFirewall(u, request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := reconcileFirewall(u, request)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Changed || second.Changed {
		t.Fatalf("changed = %v, %v", first.Changed, second.Changed)
	}
	if got := readFile(t, filepath.Join(root, "etc/nftables.conf")); got != "table inet user_owned {}\n" {
		t.Fatalf("unrelated = %q", got)
	}
	if strings.Contains(readFile(t, host.StatePath(root, "firewall.nft")), "flush ruleset") {
		t.Fatal("the snapshot flushes the ruleset")
	}
	transaction := nftTransaction(mustRender(t, request), true, true)
	if !strings.HasPrefix(transaction, "delete table inet coolify_cluster") ||
		!strings.Contains(transaction, "delete table bridge coolify_cluster_bridge") ||
		strings.Contains(transaction, "flush ruleset") ||
		strings.Contains(transaction, "user_owned") {
		t.Fatalf("transaction:\n%s", transaction)
	}
}

func TestWorkloadMeshNatBypassesNetavarkMasquerading(t *testing.T) {
	if !strings.Contains(mustRender(t, firewallRequest()),
		"chain mesh_nat { type nat hook postrouting priority srcnat - 5; policy accept; oifname \"coolify0\" ip saddr @workload_networks ip daddr @workload_networks snat ip to ip saddr; }") {
		t.Fatal("the mesh NAT chain is missing")
	}
}

func TestPublishedPortsReachAWorkloadOnThisAndOnAnotherNode(t *testing.T) {
	workloadCIDRs := []string{"100.64.0.0/24", "100.64.1.0/24"}
	// Coolify sends the same published ports to every Node. Node A
	// (10.240.0.2) runs 100.64.0.0/24, Node B (10.240.0.3) 100.64.1.0/24.
	request := func(localNodeIP string) *controlv1.FirewallReconcileRequest {
		r := firewallRequest()
		r.LocalNodeIp = localNodeIP
		r.WorkloadCidrs = slices.Clone(workloadCIDRs)
		r.PublishedPorts = []*controlv1.FirewallPublishedPort{
			publishedPortOf("udp", 5353, "100.64.1.7", 53),
			publishedPortOf("tcp", 22222, "100.64.0.5", 22, "203.0.113.77/24", "198.51.100.7/32", "203.0.113.0/24"),
		}
		return r
	}
	nodeA := mustRender(t, request("10.240.0.2"))
	nodeB := mustRender(t, request("10.240.0.3"))

	_, nat, _ := strings.Cut(nodeA, "table ip coolify_cluster_nat")
	wantNAT := " {\n" +
		" set workload_networks { type ipv4_addr; flags interval; elements = { 100.64.0.0/24, 100.64.1.0/24 } }\n" +
		" chain prerouting { type nat hook prerouting priority dstnat; policy accept; fib daddr type local tcp dport 22222 ip saddr { 198.51.100.7/32, 203.0.113.0/24 } dnat to 100.64.0.5:22; fib daddr type local udp dport 5353 dnat to 100.64.1.7:53; }\n" +
		" chain output { type nat hook output priority dstnat; policy accept; ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 22222 dnat to 100.64.0.5:22; ip daddr != 127.0.0.0/8 fib daddr type local udp dport 5353 dnat to 100.64.1.7:53; }\n" +
		" chain postrouting { type nat hook postrouting priority srcnat - 10; policy accept; ct status dnat oifname \"coolify0\" masquerade; ct status dnat ip saddr @workload_networks masquerade; }\n" +
		"}\n"
	if nat != wantNAT {
		t.Fatalf("NAT table:\n%s\nwant:\n%s", nat, wantNAT)
	}
	for _, part := range []string{
		"ct status dnat ip daddr 100.64.0.5 tcp dport 22 accept; iifname \"coolify0\" ip saddr 10.240.0.0/24 ip daddr 100.64.0.5 tcp dport 22 accept; ct status dnat ip daddr 100.64.1.7 udp dport 53 accept; iifname \"coolify0\" ip saddr 10.240.0.0/24 ip daddr 100.64.1.7 udp dport 53 accept; ct mark & 0x01000000 == 0x01000000 accept; ip saddr @workload_networks ip daddr @workload_networks drop;",
		"ct status dnat ip daddr 100.64.0.5 tcp dport 22 accept; ct status dnat ip daddr 100.64.1.7 udp dport 53 accept; ct mark & 0x01000000 == 0x01000000 accept; ip daddr 10.240.0.0/24 drop;",
	} {
		if !strings.Contains(nodeA, part) {
			t.Fatalf("missing %q", part)
		}
	}
	expect := func(got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("verdict = %s, want %s", got, want)
		}
	}
	toNodeA := func(saddr, protocol string, dport uint32) packet {
		return packet{iifname: "eth0", saddr: saddr, daddr: "192.0.2.10", protocol: protocol, dport: dport, localDaddr: true}
	}

	// A local workload: Node A translates and forwards it to the bridge
	// without masquerading, so the workload sees the client address.
	expect(evaluateNATChain(t, nodeA, "prerouting", workloadCIDRs, toNodeA("203.0.113.9", "tcp", 22222)), "dnat to 100.64.0.5:22")
	translated := packet{iifname: "eth0", oifname: "podman1", saddr: "203.0.113.9", daddr: "100.64.0.5", protocol: "tcp", dport: 22, dnat: true}
	expect(evaluateChain(t, nodeA, "forward", workloadCIDRs, translated), "accept")
	expect(evaluateNATChain(t, nodeA, "postrouting", workloadCIDRs, translated), "accept")
	// The allow-list holds, and the workload port itself stays closed.
	expect(evaluateNATChain(t, nodeA, "prerouting", workloadCIDRs, toNodeA("192.0.2.99", "tcp", 22222)), "accept")
	expect(evaluateNATChain(t, nodeA, "prerouting", workloadCIDRs, toNodeA("203.0.113.9", "udp", 22222)), "accept")
	direct := translated
	direct.dnat = false
	expect(evaluateChain(t, nodeA, "forward", workloadCIDRs, direct), "drop")

	// A workload on Node B: Node A translates it and masquerades it over
	// WireGuard; Node B accepts it from Node A's mesh address.
	expect(evaluateNATChain(t, nodeA, "prerouting", workloadCIDRs, toNodeA("192.0.2.99", "udp", 5353)), "dnat to 100.64.1.7:53")
	remote := packet{iifname: "eth0", oifname: "coolify0", saddr: "192.0.2.99", daddr: "100.64.1.7", protocol: "udp", dport: 53, dnat: true}
	expect(evaluateChain(t, nodeA, "forward", workloadCIDRs, remote), "accept")
	expect(evaluateNATChain(t, nodeA, "postrouting", workloadCIDRs, remote), "masquerade")
	onNodeB := packet{iifname: "coolify0", oifname: "podman1", saddr: "10.240.0.2", daddr: "100.64.1.7", protocol: "udp", dport: 53}
	expect(evaluateChain(t, nodeB, "forward", workloadCIDRs, onNodeB), "accept")
	// Only the published destination port.
	otherPort := onNodeB
	otherPort.dport = 54
	expect(evaluateChain(t, nodeB, "forward", workloadCIDRs, otherPort), "drop")

	// From Node A itself: translated in output, but not from loopback.
	fromNode := func(daddr string) packet {
		return packet{saddr: "192.0.2.10", daddr: daddr, protocol: "tcp", dport: 22222, localDaddr: true}
	}
	expect(evaluateNATChain(t, nodeA, "output", workloadCIDRs, fromNode("192.0.2.10")), "dnat to 100.64.0.5:22")
	expect(evaluateNATChain(t, nodeA, "output", workloadCIDRs, fromNode("127.0.0.1")), "accept")
	localOutput := func(dnat bool) packet {
		return packet{saddr: "192.0.2.10", daddr: "100.64.0.5", protocol: "tcp", dport: 22, dnat: dnat}
	}
	expect(evaluateChain(t, nodeA, "output", workloadCIDRs, localOutput(true)), "accept")
	expect(evaluateChain(t, nodeA, "output", workloadCIDRs, localOutput(false)), "drop")

	// From a workload to a Node address: masqueraded, so the reply of a
	// workload on the same bridge returns through the translation.
	fromWorkload := packet{iifname: "podman1", oifname: "podman1", saddr: "100.64.0.9", daddr: "100.64.1.7", protocol: "udp", dport: 53, dnat: true}
	expect(evaluateChain(t, nodeA, "forward", workloadCIDRs, fromWorkload), "accept")
	expect(evaluateNATChain(t, nodeA, "postrouting", workloadCIDRs, fromWorkload), "masquerade")
}

func TestWithoutPublishedPortsTheTransactionRemovesTheNatTable(t *testing.T) {
	without := mustRender(t, firewallRequest())
	if strings.Contains(without, "coolify_cluster_nat") || strings.Contains(without, "ct status dnat") {
		t.Fatal("a ruleset without published ports has NAT rules")
	}
	want := "delete table inet coolify_cluster\ndelete table bridge coolify_cluster_bridge\ntable ip coolify_cluster_nat\ndelete table ip coolify_cluster_nat\n" + without
	if got := nftTransaction(without, true, true); got != want {
		t.Fatalf("transaction:\n%s", got)
	}
	// With published ports the old table goes before the new one loads.
	request := firewallRequest()
	request.PublishedPorts = []*controlv1.FirewallPublishedPort{publishedPortOf("tcp", 5432, "100.64.0.5", 5432)}
	transaction := nftTransaction(mustRender(t, request), false, false)
	if strings.Index(transaction, "delete table ip coolify_cluster_nat") >= strings.Index(transaction, "table ip coolify_cluster_nat {") {
		t.Fatal("the old NAT table must go first")
	}
}

func TestPublishedPortsChangeTheAppliedHash(t *testing.T) {
	root := t.TempDir()
	u := testUnit(root)
	without, err := reconcileFirewall(u, firewallRequest())
	if err != nil {
		t.Fatal(err)
	}
	if snapshotPublishesPorts(root) {
		t.Fatal("no port is published yet")
	}
	request := firewallRequest()
	request.PublishedPorts = []*controlv1.FirewallPublishedPort{publishedPortOf("tcp", 5432, "100.64.0.5", 5432)}
	with, err := reconcileFirewall(u, request)
	if err != nil {
		t.Fatal(err)
	}
	if !with.Changed || !snapshotPublishesPorts(root) {
		t.Fatal("the published port must be applied")
	}
	oldHash := without.GetState().GetConfigurationHash()
	if with.GetState().GetConfigurationHash() == oldHash {
		t.Fatal("the hash did not change")
	}
	if !inspectFirewall(root, request.GetRevision(), oldHash).GetDrifted() {
		t.Fatal("the old hash must count as drifted")
	}
}

func TestPublishedPortsRejectInvalidAndReservedPorts(t *testing.T) {
	request := func(ports ...*controlv1.FirewallPublishedPort) *controlv1.FirewallReconcileRequest {
		r := firewallRequest()
		r.PublishedPorts = ports
		return r
	}
	valid := func(port *controlv1.FirewallPublishedPort) bool {
		_, err := renderFirewall(request(port))
		return err == nil
	}
	tcp := func(hostPort uint32) *controlv1.FirewallPublishedPort {
		return publishedPortOf("tcp", hostPort, "100.64.0.5", 22)
	}
	for _, invalid := range []*controlv1.FirewallPublishedPort{
		publishedPortOf("sctp", 5432, "100.64.0.5", 5432),
		publishedPortOf("TCP", 5432, "100.64.0.5", 5432),
		publishedPortOf("", 5432, "100.64.0.5", 5432),
		tcp(0),
		tcp(65_536),
		publishedPortOf("tcp", 5432, "100.64.0.5", 0),
		publishedPortOf("tcp", 5432, "100.64.0.5", 65_536),
		publishedPortOf("tcp", 5432, "192.0.2.1", 5432),
		publishedPortOf("tcp", 5432, "10.240.0.2", 5432),
		publishedPortOf("tcp", 5432, "100.64.0.5 accept", 5432),
		publishedPortOf("tcp", 5432, "", 5432),
		publishedPortOf("tcp", 5432, "100.64.0.5", 5432, "203.0.113.0/33"),
		publishedPortOf("tcp", 5432, "100.64.0.5", 5432, "203.0.113.9"),
		publishedPortOf("tcp", 5432, "100.64.0.5", 5432, "2001:db8::/32"),
		publishedPortOf("tcp", 5432, "100.64.0.5", 5432, "0.0.0.0/0 } accept"),
	} {
		if valid(invalid) {
			t.Fatalf("accepted %v", invalid)
		}
	}
	for _, reserved := range []uint32{51_820, 53, 80, 443, 8787, 8080, 8888, 7800, 7899} {
		_, err := renderFirewall(request(tcp(reserved)))
		if want := fmt.Sprintf("The host port %d is reserved for the Node.", reserved); err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %s", err, want)
		}
		if valid(publishedPortOf("udp", reserved, "100.64.0.5", 22)) {
			t.Fatalf("accepted udp %d", reserved)
		}
	}
	// The WireGuard port of the request, not a default.
	other := request(tcp(51_999))
	other.WireguardPort = 51_999
	if _, err := renderFirewall(other); err == nil {
		t.Fatal("accepted the WireGuard port")
	}
	for _, allowed := range []uint32{1, 22, 7799, 7900, 51_821, 65_535} {
		if !valid(tcp(allowed)) {
			t.Fatalf("refused %d", allowed)
		}
	}

	// Unique by protocol and host port.
	if _, err := renderFirewall(request(tcp(5432), publishedPortOf("tcp", 5432, "100.64.1.9", 5432))); err == nil || err.Error() != "The firewall published ports must be unique." {
		t.Fatalf("error = %v", err)
	}
	if _, err := renderFirewall(request(tcp(5432), publishedPortOf("udp", 5432, "100.64.0.5", 22))); err != nil {
		t.Fatal(err)
	}

	withSources := func(count int) *controlv1.FirewallPublishedPort {
		port := tcp(5432)
		for index := range count {
			port.SourceCidrs = append(port.SourceCidrs, fmt.Sprintf("203.0.%d.0/24", index))
		}
		return port
	}
	if !valid(withSources(64)) || valid(withSources(65)) {
		t.Fatal("the source limit is not 64")
	}
	ports := func(count uint32) []*controlv1.FirewallPublishedPort {
		var out []*controlv1.FirewallPublishedPort
		for index := uint32(1); index <= count; index++ {
			out = append(out, tcp(10_000+index))
		}
		return out
	}
	if _, err := renderFirewall(request(ports(1000)...)); err != nil {
		t.Fatal(err)
	}
	if _, err := renderFirewall(request(ports(1001)...)); err == nil {
		t.Fatal("accepted 1001 ports")
	}
}

func TestCorrosionConfigurationIsPinnedBoundAndHardened(t *testing.T) {
	root := t.TempDir()
	result, err := reconcileCorrosion(root, corrosionRequest("cluster-one", "10.240.0.3:8787"))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed {
		t.Fatal("the first reconcile must change")
	}
	config := readFile(t, filepath.Join(root, "etc/corrosion/config.toml"))
	unit := readFile(t, filepath.Join(root, "etc/systemd/system/corrosion.service"))
	schema := readFile(t, filepath.Join(root, schemaFile))
	if !strings.Contains(config, "10.240.0.2:8787") || !strings.Contains(config, "10.240.0.2:8080") {
		t.Fatalf("config:\n%s", config)
	}
	if !strings.Contains(unit, "NoNewPrivileges=true") || !strings.Contains(unit, "ProtectSystem=strict") || strings.Contains(unit, "wg-quick@coolify0.service") {
		t.Fatalf("unit:\n%s", unit)
	}
	for _, part := range []string{"owner_node_ip", "expires_at", "state TEXT NOT NULL DEFAULT ''", "health TEXT NOT NULL DEFAULT ''",
		"updated_at INTEGER NOT NULL DEFAULT 0", "expires_at INTEGER NOT NULL DEFAULT 0"} {
		if !strings.Contains(schema, part) {
			t.Fatalf("schema misses %q", part)
		}
	}
	if got := readFile(t, filepath.Join(root, ownerFile)); got != "10.240.0.2\n" {
		t.Fatalf("owner = %q", got)
	}
	if got := readFile(t, filepath.Join(root, nodeNameFile)); got != "worker-1\n" {
		t.Fatalf("node name = %q", got)
	}
	if got := mode(t, filepath.Join(root, nodeNameFile)); got != 0o644 {
		t.Fatalf("mode = %o", got)
	}
}

func TestCorrosionReconcileWithUnchangedInputsPlansNoRestart(t *testing.T) {
	root := t.TempDir()
	request := corrosionRequest("cluster-one", "10.240.0.3:8787")
	first, err := writeCorrosionFiles(root, request)
	if err != nil {
		t.Fatal(err)
	}
	if !(first.config && first.unit && first.clusterID && first.dnsUnit && first.schema) {
		t.Fatalf("first = %+v", first)
	}
	if got := corrosionSteps(first, false); !slices.Equal(got, []corrosionStep{stepDaemonReload, stepRestartWithClusterID, stepRestartDiscoveryDNS}) {
		t.Fatalf("steps = %v", got)
	}
	if result, err := reconcileCorrosion(root, request); err != nil || !result.Changed {
		t.Fatalf("result = %v, %v", result, err)
	}
	again, err := writeCorrosionFiles(root, request)
	if err != nil {
		t.Fatal(err)
	}
	if again != (corrosionChanges{}) || len(corrosionSteps(again, true)) != 0 {
		t.Fatalf("again = %+v", again)
	}
	if result, err := reconcileCorrosion(root, request); err != nil || result.Changed {
		t.Fatalf("result = %v, %v", result, err)
	}
}

func TestCorrosionReconcilePlansTheActionEachChangeNeeds(t *testing.T) {
	root := t.TempDir()
	if _, err := reconcileCorrosion(root, corrosionRequest("cluster-one", "10.240.0.3:8787")); err != nil {
		t.Fatal(err)
	}
	write := func(request *controlv1.CorrosionReconcileRequest) corrosionChanges {
		t.Helper()
		changes, err := writeCorrosionFiles(root, request)
		if err != nil {
			t.Fatal(err)
		}
		return changes
	}
	steps := func(changes corrosionChanges, active bool, want ...corrosionStep) {
		t.Helper()
		if got := corrosionSteps(changes, active); !slices.Equal(got, want) {
			t.Fatalf("steps = %v, want %v", got, want)
		}
	}

	// A new peer changes the configuration: one restart, the cluster ID
	// stays.
	changes := write(corrosionRequest("cluster-one", "10.240.0.3:8787", "10.240.0.4:8787"))
	if !changes.config || !changes.metadata || changes.clusterID {
		t.Fatalf("changes = %+v", changes)
	}
	steps(changes, true, stepRestart)

	// Another cluster: restart, set the new cluster ID, restart.
	other := corrosionRequest("cluster-two", "10.240.0.3:8787", "10.240.0.4:8787")
	changes = write(other)
	if !changes.clusterID || changes.config {
		t.Fatalf("changes = %+v", changes)
	}
	steps(changes, true, stepRestartWithClusterID)

	// An outdated unit: reload systemd and restart.
	writeFile(t, root, "etc/systemd/system/corrosion.service", "[Service]\nExecStart=/old\n")
	changes = write(other)
	if !changes.unit {
		t.Fatalf("changes = %+v", changes)
	}
	steps(changes, true, stepDaemonReload, stepRestart)

	// An outdated schema on a running Corrosion: reload, no restart.
	writeFile(t, root, schemaFile, "CREATE TABLE IF NOT EXISTS workload_endpoints (old);\n")
	changes = write(other)
	if changes != (corrosionChanges{schema: true}) {
		t.Fatalf("changes = %+v", changes)
	}
	steps(changes, true, stepReloadSchema)
	// A stopped Corrosion restarts and loads the schema on start.
	steps(changes, false, stepRestart)
	if result, err := reconcileCorrosion(root, other); err != nil || !result.Changed {
		t.Fatalf("result = %v, %v", result, err)
	}
	if got := readFile(t, filepath.Join(root, schemaFile)); got != corrosion.Schema() {
		t.Fatal("the schema was not rewritten")
	}

	// Nothing changed, but Corrosion is not running: start it.
	steps(corrosionChanges{}, false, stepRestart)

	// Only the DNS unit changed: reload systemd and restart the DNS service.
	writeFile(t, root, "etc/systemd/system/coolify-discovery-dns.service", "[Service]\nExecStart=/old\n")
	steps(write(other), true, stepDaemonReload, stepRestartDiscoveryDNS)

	// The owner metadata does not touch the services.
	renamed := corrosionRequest("cluster-two", "10.240.0.3:8787", "10.240.0.4:8787")
	renamed.NodeDnsName = "worker-9"
	changes = write(renamed)
	if !changes.metadata || !changes.any() {
		t.Fatalf("changes = %+v", changes)
	}
	steps(changes, true)
}

func TestCorrosionReconcileRejectsAnInvalidNodeDnsNameBeforeWriting(t *testing.T) {
	for _, invalid := range []string{"", "-worker", "worker-", "worker.one", "worker_one", "a\nb"} {
		root := t.TempDir()
		request := corrosionRequest("cluster-one")
		request.NodeDnsName = invalid
		if _, err := reconcileCorrosion(root, request); err == nil || err.Error() != "The Corrosion Node DNS name is invalid." {
			t.Fatalf("%q: error = %v", invalid, err)
		}
		if _, err := renderCorrosion(request); err == nil {
			t.Fatalf("%q rendered", invalid)
		}
		if exists(filepath.Join(root, nodeNameFile)) || exists(filepath.Join(root, "etc/corrosion/config.toml")) {
			t.Fatalf("%q wrote files", invalid)
		}
	}
	tooLong := corrosionRequest("cluster-one")
	tooLong.NodeDnsName = strings.Repeat("a", 64)
	if _, err := renderCorrosion(tooLong); err == nil {
		t.Fatal("accepted a 64-character name")
	}
}

func TestCorrosionConfigurationRejectsNonIpBindingsAndPeerInjection(t *testing.T) {
	request := corrosionRequest("cluster-one", "10.240.0.3:8787")
	request.BindAddress = "0.0.0.0"
	if _, err := renderCorrosion(request); err == nil {
		t.Fatal("accepted an unspecified bind address")
	}
	request.BindAddress = "10.240.0.2"
	request.Peers = []string{"10.240.0.3:8787\"\nplaintext = false"}
	if _, err := renderCorrosion(request); err == nil {
		t.Fatal("accepted an injected peer")
	}
}

func TestCorrosionDownloadIsPinnedToTheTestedReleaseAndArchitecture(t *testing.T) {
	url, err := corrosionDownload(CorrosionVersion, "x86_64")
	if err != nil || url != "https://github.com/coollabsio/corrosion/releases/download/v1.0.0/corrosion-x86_64-unknown-linux-gnu.tar.gz" {
		t.Fatalf("url = %s, %v", url, err)
	}
	if _, err := corrosionDownload(CorrosionVersion, "unknown"); err == nil {
		t.Fatal("accepted an unknown architecture")
	}
}

func TestCorrosionClusterIdIsStableNonzeroAndBounded(t *testing.T) {
	first, _ := corrosionClusterID("cluster-one")
	second, _ := corrosionClusterID("cluster-one")
	if first != second || first == 0 {
		t.Fatalf("ids = %d, %d", first, second)
	}
	if _, err := corrosionClusterID(""); err == nil {
		t.Fatal("accepted an empty cluster ID")
	}
}

func TestCorrosionMembershipRequiresEveryExpectedPeerAndCluster(t *testing.T) {
	out := []byte(`{
	  "id": {"addr": "10.240.0.3:8787", "cluster_id": 42},
	  "state": "Alive"
	}`)
	if !corrosionMembershipConverged(corrosionAliveMemberCount(out, 42), 42, 1) {
		t.Fatal("one alive peer converges")
	}
	if corrosionMembershipConverged(corrosionAliveMemberCount(out, 43), 43, 1) {
		t.Fatal("another cluster does not converge")
	}
	if corrosionMembershipConverged(corrosionAliveMemberCount(out, 42), 42, 2) {
		t.Fatal("a missing peer does not converge")
	}
	if corrosionMembershipConverged(5, 0, 1) {
		t.Fatal("cluster ID 0 does not converge")
	}
	if !corrosionMembershipConverged(0, 42, 0) {
		t.Fatal("no peers converge")
	}
}

func TestCorrosionAliveMemberCountCountsOnlyAliveMembersOfTheCluster(t *testing.T) {
	out := []byte(`{
	  "id": {"addr": "10.240.0.3:8787", "cluster_id": 42},
	  "state": "Alive"
	}
	{
	  "id": {"addr": "10.240.0.4:8787", "cluster_id": 42},
	  "state": "Down"
	}
	{
	  "id": {"addr": "10.240.0.5:8787", "cluster_id": 7},
	  "state": "Alive"
	}`)
	for _, c := range []struct {
		cluster uint16
		want    uint64
	}{{42, 1}, {7, 1}, {0, 0}} {
		if got := corrosionAliveMemberCount(out, c.cluster); got != c.want {
			t.Fatalf("cluster %d = %d", c.cluster, got)
		}
	}
	if got := corrosionAliveMemberCount(nil, 42); got != 0 {
		t.Fatalf("empty = %d", got)
	}
}

func TestCorrosionAliveMemberCountFallsBackForUnstructuredOutput(t *testing.T) {
	out := []byte(`member "cluster_id": 42 "state": "Alive" trailing text`)
	if got := corrosionAliveMemberCount(out, 42); got != 1 {
		t.Fatalf("42 = %d", got)
	}
	if got := corrosionAliveMemberCount(out, 43); got != 0 {
		t.Fatalf("43 = %d", got)
	}
}

func TestCorrosionDnsUnitBindsOnlyToTheNodeWireguardIp(t *testing.T) {
	unit, err := corrosionDNSUnit("10.240.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unit, "discovery-dns --bind 10.240.0.2:53") || strings.Contains(unit, "0.0.0.0") || !strings.Contains(unit, "NoNewPrivileges=true") {
		t.Fatalf("unit:\n%s", unit)
	}
}

func TestObservedWireguardStateDiscardsThePrivateAndPresharedKeys(t *testing.T) {
	state, err := parseWireguardDump("coolify0", []byte("private-secret\tpublic-local\t51820\toff\npeer-public\tpreshared-secret\t192.0.2.2:51820\t10.240.0.3/32\t1234\t5\t7\t25\n"))
	if err != nil {
		t.Fatal(err)
	}
	if state.PublicKey != "public-local" || state.Peers[0].LatestHandshakeUnixSeconds != 1234 {
		t.Fatalf("state = %v", state)
	}
	visible := fmt.Sprint(state)
	if strings.Contains(visible, "private-secret") || strings.Contains(visible, "preshared-secret") {
		t.Fatal("the state exposes a key")
	}
}

func TestClusterLeaveRemovesOnlyManagedNetworkStateAndIsIdempotent(t *testing.T) {
	root := t.TempDir()
	managed := []string{
		"etc/wireguard/coolify0.conf",
		"var/lib/coolify/network/coolify0.state",
		"var/lib/coolify/network/coolify0.last-good.conf",
		"var/lib/coolify/network/coolify0.key",
		"var/lib/coolify/network/firewall.state",
		"etc/corrosion/config.toml",
		"etc/corrosion/schemas/coolify.sql",
		"etc/corrosion/coolify-owner",
		"etc/corrosion/coolify-node-name",
		"etc/corrosion/coolify-cluster-id",
		"etc/corrosion/coolify-peer-count",
		"etc/systemd/system/corrosion.service",
		"etc/systemd/system/coolify-discovery-dns.service",
		"var/lib/corrosion/db.sqlite",
		"etc/systemd/system/coolify-ingress.service",
		"etc/coolify-ingress/caddy.json",
		"var/lib/coolify/network/ingress.state",
	}
	for _, relative := range managed {
		writeFile(t, root, relative, "managed")
	}
	writeFile(t, root, "etc/systemd/system/example.service", "keep")
	request := &controlv1.ClusterLeaveRequest{Interface: "coolify0", OwnerNodeIp: "10.240.0.2", WorkloadCidrs: []string{"100.64.0.0/24"}}
	u := testUnit(root)

	for range 2 {
		result, err := u.leaveCluster(request)
		if err != nil {
			t.Fatal(err)
		}
		if !result.WireguardRemoved || !result.FirewallRemoved || !result.DiscoveryRemoved {
			t.Fatalf("result = %v", result)
		}
	}
	if !exists(filepath.Join(root, "etc/systemd/system/example.service")) {
		t.Fatal("an unrelated unit was removed")
	}
	for _, relative := range managed {
		if exists(filepath.Join(root, relative)) {
			t.Fatalf("%s survived", relative)
		}
	}
	if exists(filepath.Join(root, "etc/coolify-ingress")) {
		t.Fatal("the ingress directory survived")
	}
}

func TestCorrosionUnitsRestartForeverAndDnsDoesNotStopWithCorrosion(t *testing.T) {
	unitSection, serviceSection, _ := strings.Cut(corrosionUnit, "[Service]")
	if !strings.Contains(unitSection, "StartLimitIntervalSec=0\n") ||
		!strings.Contains(serviceSection, "Restart=always\nRestartSec=5s\n") ||
		strings.Contains(corrosionUnit, "Restart=on-failure") {
		t.Fatalf("unit:\n%s", corrosionUnit)
	}
	dns, _ := corrosionDNSUnit("10.240.0.2")
	dnsUnitSection, dnsServiceSection, _ := strings.Cut(dns, "[Service]")
	if !strings.Contains(dnsUnitSection, "After=corrosion.service\nWants=corrosion.service\n") ||
		!strings.Contains(dnsUnitSection, "StartLimitIntervalSec=0\n") ||
		strings.Contains(dns, "Requires=corrosion.service") ||
		!strings.Contains(dnsServiceSection, "Restart=always\nRestartSec=5s\n") {
		t.Fatalf("dns unit:\n%s", dns)
	}
}

func TestRestoreReadsTheAppliedNetworkWithoutKeys(t *testing.T) {
	root := appliedRoot(t)
	applied := readAppliedNetwork(root, &fakeIngressUnit{root: root})
	wantWireguard := []appliedWireguard{{
		iface:         "coolify0",
		address:       "10.240.0.2/32",
		peerAddresses: []string{"10.240.0.3/32", "100.64.1.0/24", "10.240.0.4/32"},
	}}
	if !reflect.DeepEqual(applied.wireguard, wantWireguard) {
		t.Fatalf("wireguard = %+v", applied.wireguard)
	}
	if !reflect.DeepEqual(applied.firewall, &appliedFirewall{wireguardInterface: "coolify0", workloadCIDRs: []string{"100.64.0.0/24", "100.64.1.0/24"}}) {
		t.Fatalf("firewall = %+v", applied.firewall)
	}
	if !reflect.DeepEqual(applied.corrosion, &appliedCorrosion{unitsCurrent: true, dnsUnitInstalled: true}) {
		t.Fatalf("corrosion = %+v", applied.corrosion)
	}
	if len(applied.problems) != 0 {
		t.Fatalf("problems = %q", applied.problems)
	}
	if strings.Contains(fmt.Sprintf("%+v", applied), "private-secret") {
		t.Fatal("the applied network holds a key")
	}
}

func TestRestoreIsANoOpWithoutAnAppliedNetwork(t *testing.T) {
	root := t.TempDir()
	// Files without their applied-state partner are not an applied network.
	writeFile(t, root, "etc/wireguard/coolify0.conf", wireguardConfig)
	writeFile(t, root, "etc/corrosion/config.toml", "config")
	writeFile(t, root, "var/lib/coolify/network/mesh9.state", "1 hash\n")
	writeFile(t, root, "var/lib/coolify/network/firewall.state", "3 hash\n")

	applied := readAppliedNetwork(root, &fakeIngressUnit{root: root})
	if !applied.isEmpty() {
		t.Fatalf("applied = %+v", applied)
	}
	if plan := restorePlan(applied, live(nil, false, false)); len(plan) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestRestoreBringsBackAMissingLinkAndFirewallAndRestartsCorrosion(t *testing.T) {
	root := appliedRoot(t)
	applied := readAppliedNetwork(root, &fakeIngressUnit{root: root})
	plan := restorePlan(applied, live(nil, false, false))
	want := []restoreStep{
		{kind: stepBridgeSysctls},
		{kind: stepLoadFirewall},
		{kind: stepWireguardUp, iface: "coolify0", address: "10.240.0.2/32"},
		{kind: stepDiscoveryResolver, iface: "coolify0", address: "10.240.0.2/32", peerAddresses: applied.wireguard[0].peerAddresses},
		{kind: stepRestartCorrosion},
		{kind: stepStartDiscoveryDNS},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v", plan)
	}
	// A test root never runs host commands, so every step succeeds.
	u := testUnit(root)
	for _, step := range plan {
		if err := u.applyRestoreStep(step); err != nil {
			t.Fatalf("%s: %v", step.kind, err)
		}
	}
}

func TestRestoreKeepsALiveNetworkAndOnlyReappliesNonPersistentState(t *testing.T) {
	root := appliedRoot(t)
	applied := readAppliedNetwork(root, &fakeIngressUnit{root: root})
	plan := restorePlan(applied, live([]string{"coolify0"}, true, true))
	want := []restoreStep{
		{kind: stepBridgeSysctls},
		{kind: stepDiscoveryResolver, iface: "coolify0", address: "10.240.0.2/32", peerAddresses: applied.wireguard[0].peerAddresses},
		{kind: stepStartDiscoveryDNS},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v", plan)
	}

	// Only one firewall table missing still reloads, replacing the other.
	partial := live([]string{"coolify0"}, true, true)
	partial.bridgeTableExists = false
	plan = restorePlan(applied, partial)
	if !slices.ContainsFunc(plan, func(step restoreStep) bool {
		return reflect.DeepEqual(step, restoreStep{kind: stepLoadFirewall, inetTableExists: true})
	}) {
		t.Fatalf("plan = %+v", plan)
	}
	hasRestart := func(plan []restoreStep) bool {
		return slices.ContainsFunc(plan, func(step restoreStep) bool { return step.kind == stepRestartCorrosion })
	}
	if hasRestart(plan) {
		t.Fatal("a live Corrosion was restarted")
	}
	// A failed Corrosion restarts even when the link was already up.
	if !hasRestart(restorePlan(applied, live([]string{"coolify0"}, true, false))) {
		t.Fatal("a failed Corrosion was not restarted")
	}
}

func TestRestoreRefreshesCorrosionUnitsWrittenByAnOlderSentinel(t *testing.T) {
	root := appliedRoot(t)
	writeFile(t, root, "etc/systemd/system/corrosion.service", "[Service]\nRestart=on-failure\n")
	writeFile(t, root, "etc/systemd/system/coolify-discovery-dns.service", "[Unit]\nRequires=corrosion.service\n")
	applied := readAppliedNetwork(root, nil)
	if applied.corrosion.unitsCurrent {
		t.Fatal("old units count as current")
	}
	plan := restorePlan(applied, live([]string{"coolify0"}, true, true))
	if !slices.ContainsFunc(plan, func(step restoreStep) bool { return step.kind == stepRefreshCorrosionUnits }) {
		t.Fatalf("plan = %+v", plan)
	}
	// The refresh writes the current templates; a test root skips systemd.
	if err := refreshCorrosionUnits(root); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(root, "etc/systemd/system/corrosion.service")); got != corrosionUnit {
		t.Fatalf("unit = %q", got)
	}
	if !readAppliedNetwork(root, nil).corrosion.unitsCurrent {
		t.Fatal("the refreshed units are not current")
	}
}

func TestRestoreStartsTheIngressAndRefreshesAnOutdatedUnit(t *testing.T) {
	root := appliedRoot(t)
	u := testUnit(root)
	ingress := u.node.Ports.Ingress
	if readAppliedNetwork(root, ingress).ingress != nil {
		t.Fatal("a disabled ingress was read")
	}
	writeFile(t, root, "var/lib/coolify/network/ingress.state", "enabled v2.11.7\n")
	writeFile(t, root, host.IngressUnitFile, ingress.Unit())
	applied := readAppliedNetwork(root, ingress)
	if !reflect.DeepEqual(applied.ingress, &appliedIngress{unitCurrent: true}) {
		t.Fatalf("ingress = %+v", applied.ingress)
	}
	plan := restorePlan(applied, live([]string{"coolify0"}, true, true))
	if plan[len(plan)-1].kind != stepStartIngress || slices.ContainsFunc(plan, func(step restoreStep) bool { return step.kind == stepRefreshIngressUnit }) {
		t.Fatalf("plan = %+v", plan)
	}

	writeFile(t, root, host.IngressUnitFile, "[Service]\nExecStart=/usr/local/bin/caddy run\nRestart=on-failure\n")
	applied = readAppliedNetwork(root, ingress)
	if !reflect.DeepEqual(applied.ingress, &appliedIngress{unitCurrent: false}) {
		t.Fatalf("ingress = %+v", applied.ingress)
	}
	plan = restorePlan(applied, live([]string{"coolify0"}, true, true))
	if tail := plan[len(plan)-2:]; tail[0].kind != stepRefreshIngressUnit || tail[1].kind != stepStartIngress {
		t.Fatalf("plan = %+v", plan)
	}
	// The refresh writes the current template; a test root skips systemd.
	for _, step := range plan {
		if err := u.applyRestoreStep(step); err != nil {
			t.Fatalf("%s: %v", step.kind, err)
		}
	}
	if got := readFile(t, filepath.Join(root, host.IngressUnitFile)); got != ingress.Unit() {
		t.Fatalf("unit = %q", got)
	}
	if !readAppliedNetwork(root, ingress).ingress.unitCurrent {
		t.Fatal("the refreshed unit is not current")
	}
}

func TestRestoreNeverRecreatesAnIngressUnitThatWasRemoved(t *testing.T) {
	root := t.TempDir()
	u := testUnit(root)
	if err := u.applyRestoreStep(restoreStep{kind: stepRefreshIngressUnit}); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(root, host.IngressUnitFile)) {
		t.Fatal("the removed ingress unit came back")
	}
	if !readAppliedNetwork(root, u.node.Ports.Ingress).isEmpty() {
		t.Fatal("the root has an applied network")
	}
}

func TestRestoreReportsAppliedStateItCannotRead(t *testing.T) {
	root := appliedRoot(t)
	writeFile(t, root, "etc/wireguard/coolify0.conf", "[Interface]\nPrivateKey = private-secret\n")
	writeFile(t, root, "var/lib/coolify/network/firewall.last-good.nft", "table inet coolify_cluster {}\n")
	applied := readAppliedNetwork(root, nil)
	if len(applied.wireguard) != 0 || applied.firewall != nil || len(applied.problems) != 2 || applied.isEmpty() {
		t.Fatalf("applied = %+v", applied)
	}
	if strings.Contains(fmt.Sprintf("%+v", applied), "private-secret") {
		t.Fatal("a problem exposes the key")
	}
}

func TestFirewallSnapshotParsingAcceptsNftListOutput(t *testing.T) {
	listed := "table inet coolify_cluster {\n\tset workload_networks {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 100.64.0.0/24, 100.64.1.0/24,\n\t\t\t     100.64.2.5 }\n\t}\n\n\tchain input {\n\t\tiifname \"mesh0\" ip saddr != 10.240.0.0/24 ip saddr != @workload_networks drop\n\t}\n}\n"
	want := &appliedFirewall{wireguardInterface: "mesh0", workloadCIDRs: []string{"100.64.0.0/24", "100.64.1.0/24", "100.64.2.5/32"}}
	if got := parseFirewallSnapshot(listed); !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed = %+v", got)
	}
	if got := parseFirewallSnapshot("iifname \"../eth0\" set workload_networks { elements = { 100.64.0.0/24 } }"); got != nil {
		t.Fatalf("parsed = %+v", got)
	}
	if got := parseFirewallSnapshot("iifname \"mesh0\""); got != nil {
		t.Fatalf("parsed = %+v", got)
	}
}

func TestClusterLeaveRejectsUntrustedNetworkIdentifiers(t *testing.T) {
	if validateClusterLeave(&controlv1.ClusterLeaveRequest{Interface: "../../eth0", OwnerNodeIp: "10.240.0.2"}) == nil {
		t.Fatal("accepted a path as the interface")
	}
	if validateClusterLeave(&controlv1.ClusterLeaveRequest{Interface: "coolify0", OwnerNodeIp: "not-an-ip"}) == nil {
		t.Fatal("accepted an invalid owner address")
	}
}
