package net

import (
	"cmp"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/ingress"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	meshNATChain = "mesh_nat"
	nftBridge    = "coolify_cluster_bridge"
	// nftNAT holds the published ports (decision 0016). It exists only while
	// a port is published.
	nftNAT = "coolify_cluster_nat"
	// nftLocalPorts holds the local rules of the published ports (decision
	// 0037 of Coolify): the converger translates a port to the active slot of
	// the container on this Node. It exists only while such a port exists.
	nftLocalPorts = "coolify_cluster_ports"
	// LocalPortMark is the connection mark of a connection that a local rule
	// translated. The firewall table accepts it, because the converger owns
	// the destination.
	LocalPortMark = "0x01000000"
	// localPortsContextFile holds the WireGuard interface and the cluster
	// CIDR of the applied firewall, for the local rules: a connection that
	// another Node translated comes from its mesh address.
	localPortsContextFile = "local-ports.context"
	bridgeSysctlFile      = "etc/sysctl.d/90-coolify-workload-firewall.conf"

	// The Corrosion gossip and API ports, and the default PORT of the
	// Sentinel API.
	corrosionGossipPort    = 8787
	corrosionAPIPort       = 8080
	sentinelAPIPort        = 8888
	maxPublishedPorts      = 1000
	maxPublishedPortSource = 64
)

// reservedHostPort is a port that the Node uses itself. The DNAT of a
// published port matches every local address, so it would take the port
// from the local listener.
func reservedHostPort(port, wireguardPort uint32) bool {
	switch port {
	case wireguardPort, 53, 80, 443, corrosionGossipPort, corrosionAPIPort, sentinelAPIPort:
		return true
	}
	return port >= uint32(host.TransferPortFirst) && port <= uint32(host.TransferPortLast)
}

// publishedPort is a validated published port of the request.
type publishedPort struct {
	protocol      string
	hostPort      uint32
	destinationIP string
	containerPort uint32
	// sourceCIDRs are network addresses with their prefix, sorted and
	// unique. Empty allows every source.
	sourceCIDRs []string
	// remote is a rule of decision 0037 of Coolify: the destination is the
	// mesh address of the Node that runs the workload, with the same port.
	// Its local rule translates the connection again.
	remote bool
}

func publishedPorts(request *controlv1.FirewallReconcileRequest) ([]publishedPort, error) {
	invalid := errors.New("The firewall published ports are invalid.")
	if len(request.GetPublishedPorts()) > maxPublishedPorts {
		return nil, invalid
	}
	ports := make([]publishedPort, 0, len(request.GetPublishedPorts()))
	for _, port := range request.GetPublishedPorts() {
		destination := port.GetDestinationIp()
		workloadDestination := inAnyCIDR(destination, request.GetWorkloadCidrs())
		// Another Node of the mesh, never this Node: a rule to itself would
		// translate in a loop.
		remote := !workloadDestination &&
			host.IPv4InCIDR(destination, request.GetClusterCidr()) &&
			destination != request.GetLocalNodeIp() &&
			port.GetContainerPort() == port.GetHostPort()
		valid := (port.GetProtocol() == "tcp" || port.GetProtocol() == "udp") &&
			port.GetHostPort() >= 1 && port.GetHostPort() <= 65_535 &&
			port.GetContainerPort() >= 1 && port.GetContainerPort() <= 65_535 &&
			len(port.GetSourceCidrs()) <= maxPublishedPortSource &&
			validIPv4(destination) &&
			(workloadDestination || remote)
		sources := map[string]bool{}
		for _, cidr := range port.GetSourceCidrs() {
			network, ok := host.IPv4Network(cidr)
			if !ok {
				valid = false
				break
			}
			sources[network] = true
		}
		if !valid {
			return nil, invalid
		}
		if reservedHostPort(port.GetHostPort(), request.GetWireguardPort()) {
			return nil, fmt.Errorf("The host port %d is reserved for the Node.", port.GetHostPort())
		}
		ports = append(ports, publishedPort{
			protocol:      port.GetProtocol(),
			hostPort:      port.GetHostPort(),
			destinationIP: destination,
			containerPort: port.GetContainerPort(),
			sourceCIDRs:   slices.Sorted(mapKeys(sources)),
			remote:        remote,
		})
	}
	slices.SortFunc(ports, func(a, b publishedPort) int {
		return cmp.Or(strings.Compare(a.protocol, b.protocol), cmp.Compare(a.hostPort, b.hostPort))
	})
	for i := 1; i < len(ports); i++ {
		if ports[i].protocol == ports[i-1].protocol && ports[i].hostPort == ports[i-1].hostPort {
			return nil, errors.New("The firewall published ports must be unique.")
		}
	}
	return ports, nil
}

func mapKeys(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for key := range m {
			if !yield(key) {
				return
			}
		}
	}
}

// renderPublishedPorts is the NAT table of the published ports, or "" without
// one.
//
// A connection to any local address of the Node is translated to the
// workload. Connections from the Node itself are translated in output too,
// without the source allow-list. Loopback is left out, because a packet from
// 127.0.0.1 cannot be routed to a workload. A translated connection that
// leaves through WireGuard is masqueraded, so the other Node accepts it from
// this Node's mesh address and its reply comes back here. One from a workload
// is masqueraded too, so that a reply on the same bridge does not bypass the
// translation. The postrouting chain runs before the mesh NAT chain.
func renderPublishedPorts(ports []publishedPort, workloadNetworks, wireguardInterface string) string {
	if len(ports) == 0 {
		return ""
	}
	var prerouting, output strings.Builder
	for _, port := range ports {
		matches := fmt.Sprintf("%s dport %d", port.protocol, port.hostPort)
		sources := ""
		if len(port.sourceCIDRs) > 0 {
			sources = fmt.Sprintf(" ip saddr { %s }", strings.Join(port.sourceCIDRs, ", "))
		}
		translation := fmt.Sprintf("dnat to %s:%d", port.destinationIP, port.containerPort)
		// A connection from the mesh is never sent on to a third Node, so two
		// Nodes cannot forward a port to each other.
		entry := ""
		if port.remote {
			entry = fmt.Sprintf(" iifname != \"%s\"", wireguardInterface)
		}
		fmt.Fprintf(&prerouting, " fib daddr type local%s %s%s %s;", entry, matches, sources, translation)
		fmt.Fprintf(&output, " ip daddr != 127.0.0.0/8 fib daddr type local %s %s;", matches, translation)
	}
	return "table ip " + nftNAT + " {\n" +
		" set workload_networks { type ipv4_addr; flags interval; elements = { " + workloadNetworks + " } }\n" +
		" chain prerouting { type nat hook prerouting priority dstnat; policy accept;" + prerouting.String() + " }\n" +
		" chain output { type nat hook output priority dstnat; policy accept;" + output.String() + " }\n" +
		" chain postrouting { type nat hook postrouting priority srcnat - 10; policy accept; ct status dnat oifname \"" + wireguardInterface + "\" masquerade; ct status dnat ip saddr @workload_networks masquerade; }\n" +
		"}\n"
}

// localPortsMesh is the WireGuard interface and cluster CIDR of the applied
// firewall.
type localPortsMesh struct {
	iface       string
	clusterCIDR string
}

// renderLocalPorts is the table of the local rules, or "" without one.
//
// The entry Node checks the source CIDRs. A connection that another Node
// translated comes over WireGuard from its mesh address, so it is accepted
// from the cluster CIDR without a second check. The rules run before the NAT
// table of the firewall, so a local rule wins over a rule of an older network
// revision. The connection mark lets the firewall table accept it.
func renderLocalPorts(ports []control.LocalPort, mesh *localPortsMesh) string {
	if len(ports) == 0 {
		return ""
	}
	var prerouting, output strings.Builder
	subnets := map[string]bool{}
	mark := "ct mark set ct mark | " + LocalPortMark
	for _, port := range ports {
		matches := fmt.Sprintf("%s dport %d", port.Protocol, port.HostPort)
		translation := fmt.Sprintf("%s dnat to %s:%d", mark, port.ContainerIP, port.ContainerPort)
		if len(port.SourceCIDRs) == 0 {
			fmt.Fprintf(&prerouting, " fib daddr type local %s %s;", matches, translation)
		} else {
			fmt.Fprintf(&prerouting, " fib daddr type local %s ip saddr { %s } %s;", matches, strings.Join(port.SourceCIDRs, ", "), translation)
			if mesh != nil {
				fmt.Fprintf(&prerouting, " fib daddr type local iifname \"%s\" ip saddr %s %s %s;", mesh.iface, mesh.clusterCIDR, matches, translation)
			}
		}
		fmt.Fprintf(&output, " ip daddr != 127.0.0.0/8 fib daddr type local %s %s;", matches, translation)
		if port.NetworkSubnet != "" {
			subnets[port.NetworkSubnet] = true
		}
	}
	masquerade := ""
	if len(subnets) > 0 {
		masquerade = fmt.Sprintf(" ct mark & %s == %s ip saddr { %s } masquerade;", LocalPortMark, LocalPortMark,
			strings.Join(slices.Sorted(mapKeys(subnets)), ", "))
	}
	return "table ip " + nftLocalPorts + " {\n" +
		" chain prerouting { type nat hook prerouting priority dstnat - 1; policy accept;" + prerouting.String() + " }\n" +
		" chain output { type nat hook output priority dstnat - 1; policy accept;" + output.String() + " }\n" +
		" chain postrouting { type nat hook postrouting priority srcnat - 11; policy accept;" + masquerade + " }\n" +
		"}\n"
}

func readLocalPortsMesh(root string) *localPortsMesh {
	contents, err := readString(host.StatePath(root, localPortsContextFile))
	if err != nil {
		return nil
	}
	words := strings.Fields(contents)
	if len(words) < 2 || validateInterface(words[0]) != nil || !validIPv4CIDR(words[1]) {
		return nil
	}
	return &localPortsMesh{iface: words[0], clusterCIDR: words[1]}
}

// loadLocalPorts replaces the table of the local rules in one nftables
// transaction, so a rule never points to no container while it switches to
// another slot. An empty table text removes the table. The rules are not
// stored: the converger renders them again after a restart or a reboot.
func loadLocalPorts(root, rendered string) error {
	transaction := "table ip " + nftLocalPorts + "\ndelete table ip " + nftLocalPorts + "\n" + rendered
	path := host.StatePath(root, "local-ports.transaction.nft")
	if err := host.AtomicWrite(path, []byte(transaction), 0o600); err != nil {
		return err
	}
	if !isHost(root) {
		return nil
	}
	return run("The local rules of the published ports could not be activated.", "nft", "--file", path)
}

// localPortsLoaded reports whether the table of the local rules is loaded.
// An `nft flush ruleset` removes it without Sentinel.
func localPortsLoaded(root string) bool {
	return !isHost(root) || quietStatus("nft", "list", "table", "ip", nftLocalPorts)
}

// trackedConnection is a connection tracking entry of a published port, by
// its original tuple.
type trackedConnection struct {
	source, destination, sourcePort, destinationPort string
}

// stalePortEntries are the entries of `conntrack -L` for one published port
// that still translate to another address than destinationIP. A NAT binding
// is stored with the entry, so a new connection with the source port of such
// an entry keeps the older destination until the entry ends. A TCP entry goes
// only while it has no reply, so a working connection is not cut. A UDP entry
// goes also with a reply, because a client that keeps sending would never
// leave the older destination.
func stalePortEntries(listing, protocol, destinationIP string) []trackedConnection {
	var entries []trackedConnection
	for _, line := range lines(listing) {
		words := strings.Fields(line)
		if len(words) == 0 || words[0] != protocol {
			continue
		}
		var original []string
		replySource, hasReplySource := "", false
		unreplied := false
		for _, word := range words {
			if word == "[UNREPLIED]" {
				unreplied = true
				continue
			}
			key, value, found := strings.Cut(word, "=")
			if !found {
				continue
			}
			switch {
			case (key == "src" || key == "dst" || key == "sport" || key == "dport") && len(original) < 4:
				original = append(original, value)
			case key == "src" && !hasReplySource:
				replySource, hasReplySource = value, true
			}
		}
		if len(original) != 4 || !hasReplySource {
			continue
		}
		// Not translated, or translated to the current destination.
		if replySource != original[1] && replySource != destinationIP && (unreplied || protocol == "udp") {
			entries = append(entries, trackedConnection{
				source:          original[0],
				destination:     original[1],
				sourcePort:      original[2],
				destinationPort: original[3],
			})
		}
	}
	return entries
}

// portDestination is a published port and its current destination.
type portDestination struct {
	protocol      string
	hostPort      uint32
	destinationIP string
}

// clearStalePortEntries deletes the stale connection tracking entries of the
// published ports after their rules changed. Without the conntrack tool this
// does nothing: new source ports still work, and the entries time out.
func clearStalePortEntries(ports []portDestination) {
	for _, port := range ports {
		listing, err := host.OutputWithTimeout(exec.Command("conntrack", "-L", "-p", port.protocol, "--orig-port-dst", strconv.FormatUint(uint64(port.hostPort), 10)), host.CommandTimeout)
		if err != nil {
			return
		}
		for _, entry := range stalePortEntries(host.Lossy(listing.Stdout), port.protocol, port.destinationIP) {
			runBestEffort("conntrack", "-D", "-p", port.protocol,
				"--orig-src", entry.source,
				"--orig-dst", entry.destination,
				"--orig-port-src", entry.sourcePort,
				"--orig-port-dst", entry.destinationPort)
		}
	}
}

func ruleAllow(rule *controlv1.FirewallRule) string {
	if rule.GetProtocol() == "icmp" {
		return fmt.Sprintf("ip saddr %s ip daddr %s ip protocol icmp accept;", rule.GetSourceIp(), rule.GetDestinationIp())
	}
	return fmt.Sprintf("ip saddr %s ip daddr %s %s dport %d accept;", rule.GetSourceIp(), rule.GetDestinationIp(), rule.GetProtocol(), rule.GetPort())
}

func invalidFirewall(request *controlv1.FirewallReconcileRequest) bool {
	workloadCIDRs := request.GetWorkloadCidrs()
	if request.GetRevision() == 0 ||
		request.GetWireguardPort() == 0 ||
		!validIPv4CIDR(request.GetClusterCidr()) ||
		!host.IPv4InCIDR(request.GetLocalNodeIp(), request.GetClusterCidr()) ||
		validateInterface(request.GetWireguardInterface()) != nil ||
		len(workloadCIDRs) == 0 ||
		len(workloadCIDRs) > 10_000 ||
		slices.ContainsFunc(workloadCIDRs, func(cidr string) bool { return !validIPv4CIDR(cidr) }) ||
		len(request.GetRules()) > 100_000 ||
		len(request.GetIngressRules()) > 100_000 ||
		len(request.GetIngressProcessRules()) > 100_000 ||
		len(request.GetOutboundBlockedIps()) > 100_000 ||
		len(request.GetStackRules()) > 100_000 {
		return true
	}
	workloadAddress := func(ip string) bool { return validIPv4(ip) && inAnyCIDR(ip, workloadCIDRs) }
	for _, rule := range request.GetStackRules() {
		if !workloadAddress(rule.GetSourceIp()) || !workloadAddress(rule.GetDestinationIp()) {
			return true
		}
	}
	for _, rule := range request.GetRules() {
		var badPort bool
		switch rule.GetProtocol() {
		case "tcp", "udp":
			badPort = rule.GetPort() == 0
		case "icmp":
			badPort = rule.GetPort() != 0
		default:
			badPort = true
		}
		if !validIPv4(rule.GetSourceIp()) || !validIPv4(rule.GetDestinationIp()) || badPort ||
			(!inAnyCIDR(rule.GetSourceIp(), workloadCIDRs) && !host.IPv4InCIDR(rule.GetSourceIp(), request.GetClusterCidr())) ||
			!inAnyCIDR(rule.GetDestinationIp(), workloadCIDRs) {
			return true
		}
	}
	for _, rule := range request.GetIngressRules() {
		if !validIPv4(rule.GetDestinationIp()) ||
			(rule.GetProtocol() != "tcp" && rule.GetProtocol() != "udp") ||
			rule.GetPort() == 0 || rule.GetPort() > 65_535 ||
			!inAnyCIDR(rule.GetDestinationIp(), workloadCIDRs) {
			return true
		}
	}
	for _, rule := range request.GetIngressProcessRules() {
		if !workloadAddress(rule.GetDestinationIp()) ||
			(rule.GetProtocol() != "tcp" && rule.GetProtocol() != "udp") ||
			rule.GetPort() == 0 || rule.GetPort() > 65_535 {
			return true
		}
	}
	for _, ip := range request.GetOutboundBlockedIps() {
		if !workloadAddress(ip) {
			return true
		}
	}
	return false
}

func renderFirewall(request *controlv1.FirewallReconcileRequest) (string, error) {
	return renderFirewallWith(request, nil)
}

// renderFirewallWith is the firewall snapshot. ingressUID is the uid of the
// Caddy ingress user; without it, the ingress process rules allow nothing.
func renderFirewallWith(request *controlv1.FirewallReconcileRequest, ingressUID *uint32) (string, error) {
	if invalidFirewall(request) {
		return "", errors.New("The firewall configuration is invalid.")
	}
	stackRules := make([][2]string, 0, len(request.GetStackRules()))
	for _, rule := range request.GetStackRules() {
		stackRules = append(stackRules, [2]string{rule.GetSourceIp(), rule.GetDestinationIp()})
	}
	slices.SortFunc(stackRules, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	for i := 1; i < len(stackRules); i++ {
		if stackRules[i] == stackRules[i-1] {
			return "", errors.New("The firewall stack rules must be unique.")
		}
	}
	ports, err := publishedPorts(request)
	if err != nil {
		return "", err
	}
	iface := request.GetWireguardInterface()
	clusterCIDR := request.GetClusterCidr()
	localNodeIP := request.GetLocalNodeIp()

	// The translated destinations: one this Node translated, or one another
	// Node translated and masqueraded from its mesh address.
	type destination struct {
		ip, protocol string
		port         uint32
	}
	var destinations []destination
	for _, port := range ports {
		destinations = append(destinations, destination{port.destinationIP, port.protocol, port.containerPort})
	}
	slices.SortFunc(destinations, func(a, b destination) int {
		return cmp.Or(strings.Compare(a.ip, b.ip), strings.Compare(a.protocol, b.protocol), cmp.Compare(a.port, b.port))
	})
	destinations = slices.Compact(destinations)
	var forwardPublished, outputPublished strings.Builder
	for _, d := range destinations {
		fmt.Fprintf(&forwardPublished, "ct status dnat ip daddr %s %s dport %d accept; iifname \"%s\" ip saddr %s ip daddr %s %s dport %d accept; ",
			d.ip, d.protocol, d.port, iface, clusterCIDR, d.ip, d.protocol, d.port)
		fmt.Fprintf(&outputPublished, "ct status dnat ip daddr %s %s dport %d accept; ", d.ip, d.protocol, d.port)
	}

	// Both ends are workloads, so the rules belong in forward and in the
	// bridge chain (same-Node traffic), never in output.
	var stackAllow strings.Builder
	for _, rule := range stackRules {
		fmt.Fprintf(&stackAllow, "ip saddr %s ip daddr %s accept; ", rule[0], rule[1])
	}

	elements := strings.Join(sortedUnique(request.GetWorkloadCidrs()), ", ")
	rules := slices.Clone(request.GetRules())
	slices.SortStableFunc(rules, func(a, b *controlv1.FirewallRule) int {
		return cmp.Or(
			strings.Compare(a.GetSourceIp(), b.GetSourceIp()),
			strings.Compare(a.GetDestinationIp(), b.GetDestinationIp()),
			strings.Compare(a.GetProtocol(), b.GetProtocol()),
			cmp.Compare(a.GetPort(), b.GetPort()),
		)
	})
	var allowRules, bridgeAllowRules, outputAllowRules []string
	for _, rule := range rules {
		allowRules = append(allowRules, ruleAllow(rule))
		if inAnyCIDR(rule.GetSourceIp(), request.GetWorkloadCidrs()) {
			bridgeAllowRules = append(bridgeAllowRules, ruleAllow(rule))
		}
		if rule.GetSourceIp() == localNodeIP {
			if rule.GetProtocol() == "icmp" {
				outputAllowRules = append(outputAllowRules, fmt.Sprintf("ip daddr %s ip protocol icmp accept;", rule.GetDestinationIp()))
			} else {
				outputAllowRules = append(outputAllowRules, fmt.Sprintf("ip daddr %s %s dport %d accept;", rule.GetDestinationIp(), rule.GetProtocol(), rule.GetPort()))
			}
		}
	}
	ingressRules := slices.Clone(request.GetIngressRules())
	slices.SortStableFunc(ingressRules, func(a, b *controlv1.FirewallIngressRule) int {
		return cmp.Or(
			strings.Compare(a.GetDestinationIp(), b.GetDestinationIp()),
			strings.Compare(a.GetProtocol(), b.GetProtocol()),
			cmp.Compare(a.GetPort(), b.GetPort()),
		)
	})
	var forwardIngress, outputIngress []string
	for _, rule := range ingressRules {
		forwardIngress = append(forwardIngress, fmt.Sprintf("ip saddr != @workload_networks ip daddr %s %s dport %d accept;", rule.GetDestinationIp(), rule.GetProtocol(), rule.GetPort()))
		outputIngress = append(outputIngress, fmt.Sprintf("ip daddr %s %s dport %d accept;", rule.GetDestinationIp(), rule.GetProtocol(), rule.GetPort()))
	}
	// Only the Caddy process reaches these ports from the Node, not root
	// shells or other host processes. The uid is numeric: nft resolves a user
	// name when it loads the table.
	type processRule struct {
		ip, protocol string
		port         uint32
	}
	var processRules []processRule
	for _, rule := range request.GetIngressProcessRules() {
		processRules = append(processRules, processRule{rule.GetDestinationIp(), rule.GetProtocol(), rule.GetPort()})
	}
	slices.SortFunc(processRules, func(a, b processRule) int {
		return cmp.Or(strings.Compare(a.ip, b.ip), strings.Compare(a.protocol, b.protocol), cmp.Compare(a.port, b.port))
	})
	processRules = slices.Compact(processRules)
	var outputIngressProcess strings.Builder
	if ingressUID != nil {
		for _, rule := range processRules {
			fmt.Fprintf(&outputIngressProcess, "meta skuid %d ip daddr %s %s dport %d accept; ", *ingressUID, rule.ip, rule.protocol, rule.port)
		}
	}
	// New connections from these workloads to anything outside the workload
	// networks. Replies and workload-to-workload traffic keep their rules.
	var forwardOutbound string
	if blocked := sortedUnique(request.GetOutboundBlockedIps()); len(blocked) > 0 {
		forwardOutbound = fmt.Sprintf("ip saddr { %s } ip daddr != @workload_networks drop; ", strings.Join(blocked, ", "))
	}

	// Rootless BuildKit runs the RUN steps of a build in the network
	// namespace of the host, as uids of the build range. They must not reach
	// the mesh or the workloads.
	buildUIDs := fmt.Sprintf("%d-%d", host.BuildUIDBase, host.BuildUIDBase+(host.BuildUIDCount-1))
	buildDrop := fmt.Sprintf("meta skuid %s ip daddr %s drop; meta skuid %s ip daddr @workload_networks drop;", buildUIDs, clusterCIDR, buildUIDs)

	// Netavark masquerades everything that leaves a workload network, in a
	// nat chain of its own table. Only an earlier NAT binding can stop that,
	// because the kernel ends NAT evaluation at the first binding. The mesh
	// NAT chain runs first and binds the source of workload-to-workload
	// traffic to itself, so the destination Node sees the workload address.
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", host.NftTable)
	fmt.Fprintf(&b, " set workload_networks { type ipv4_addr; flags interval; elements = { %s } }\n", elements)
	fmt.Fprintf(&b, " chain input { type filter hook input priority -5; policy accept; ct state established,related accept; udp dport %d accept; ip saddr @workload_networks udp dport 53 accept; ip saddr @workload_networks tcp dport 53 accept; ip saddr %s udp dport 8787 accept; ip saddr %[3]s ip daddr %[3]s udp dport 53 accept; ip saddr %[3]s ip daddr %[3]s tcp dport 53 accept; ip saddr %[3]s ip daddr %[3]s tcp dport 8080 accept; ip saddr %[2]s drop; iifname \"%[4]s\" ip saddr != %[2]s ip saddr != @workload_networks drop; ip saddr @workload_networks drop; }\n",
		request.GetWireguardPort(), clusterCIDR, localNodeIP, iface)
	fmt.Fprintf(&b, " chain forward { type filter hook forward priority -5; policy accept; ct state established,related accept; %s%s %s%s %sct mark & %s == %[6]s accept; ip saddr @workload_networks ip daddr @workload_networks drop; ip saddr @workload_networks ip daddr %s drop; ip saddr != @workload_networks ip daddr @workload_networks drop; }\n",
		forwardOutbound, strings.Join(allowRules, " "), stackAllow.String(), strings.Join(forwardIngress, " "), forwardPublished.String(), LocalPortMark, clusterCIDR)
	fmt.Fprintf(&b, " chain %s { type nat hook postrouting priority srcnat - 5; policy accept; oifname \"%s\" ip saddr @workload_networks ip daddr @workload_networks snat ip to ip saddr; }\n",
		meshNATChain, iface)
	fmt.Fprintf(&b, " chain output { type filter hook output priority -5; policy accept; ct state established,related accept; %s ip daddr %s udp dport 8787 accept; ip daddr %s udp dport 53 accept; ip daddr %[3]s tcp dport 53 accept; ip daddr %[3]s tcp dport 8080 accept; %s %s %s%sct mark & %s == %[8]s accept; ip daddr %[2]s drop; ip daddr @workload_networks drop; }\n",
		buildDrop, clusterCIDR, localNodeIP, strings.Join(outputAllowRules, " "), strings.Join(outputIngress, " "), outputIngressProcess.String(), outputPublished.String(), LocalPortMark)
	b.WriteString("}\n")
	fmt.Fprintf(&b, "table bridge %s {\n", nftBridge)
	fmt.Fprintf(&b, " set workload_networks { type ipv4_addr; flags interval; elements = { %s } }\n", elements)
	fmt.Fprintf(&b, " chain forward { type filter hook forward priority -200; policy accept; meta protocol != ip accept; ct state established,related accept; %s %sip saddr @workload_networks ip daddr @workload_networks drop; }\n",
		strings.Join(bridgeAllowRules, " "), stackAllow.String())
	b.WriteString("}\n")
	b.WriteString(renderPublishedPorts(ports, elements, iface))
	return b.String(), nil
}

func reconcileFirewall(u *unit, request *controlv1.FirewallReconcileRequest) (*controlv1.FirewallReconcileResult, error) {
	root := u.root
	// The firewall runs before `ingress.reconcile.v1`, so the Caddy user may
	// not exist yet.
	var ingressUID *uint32
	if isHost(root) && len(request.GetIngressProcessRules()) > 0 {
		uid, err := ingress.EnsureUID()
		if err != nil {
			return nil, err
		}
		ingressUID = &uid
	}
	snapshot, err := renderFirewallWith(request, ingressUID)
	if err != nil {
		return nil, err
	}
	configurationHash := host.Hash([]byte(snapshot))
	stateFile := host.StatePath(root, "firewall.state")
	prior, hasPrior := readStateFile(stateFile)
	// The tables can disappear without Sentinel (a firewall service reload,
	// `nft flush ruleset`), so an unchanged revision is only a no-op while
	// they are still loaded.
	if hasPrior && prior.revision == request.GetRevision() && prior.hash == configurationHash && firewallCurrent(root) {
		if err := refreshDiscoveryResolver(root); err != nil {
			return nil, err
		}
		return &controlv1.FirewallReconcileResult{
			State:             firewallState(request.GetRevision(), configurationHash),
			Changed:           false,
			RollbackCancelled: true,
		}, nil
	}
	if err := host.AtomicWrite(host.StatePath(root, "firewall.nft"), []byte(snapshot), 0o600); err != nil {
		return nil, err
	}
	if isHost(root) {
		if err := activateFirewall(root, snapshot, request); err != nil {
			return nil, err
		}
		var ports []portDestination
		for _, port := range request.GetPublishedPorts() {
			ports = append(ports, portDestination{port.GetProtocol(), port.GetHostPort(), port.GetDestinationIp()})
		}
		clearStalePortEntries(ports)
		// The new table has no volume or image transfer rules.
		if restore := u.node.Ports.RestoreTransferFirewall; restore != nil {
			restore()
		}
		if err := refreshDiscoveryResolver(root); err != nil {
			return nil, err
		}
	}
	if err := host.AtomicWrite(host.StatePath(root, localPortsContextFile),
		fmt.Appendf(nil, "%s %s\n", request.GetWireguardInterface(), request.GetClusterCidr()), 0o600); err != nil {
		return nil, err
	}
	if err := host.AtomicWrite(stateFile, fmt.Appendf(nil, "%d %s\n", request.GetRevision(), configurationHash), 0o600); err != nil {
		return nil, err
	}
	return &controlv1.FirewallReconcileResult{
		State:             firewallState(request.GetRevision(), configurationHash),
		Changed:           true,
		RollbackCancelled: true,
	}, nil
}

// nftTransaction replaces the Coolify tables in one transaction. The NAT
// table is declared before it is deleted, so the delete succeeds whether it
// exists or not, and a snapshot without published ports removes it.
func nftTransaction(snapshot string, inetTableExists, bridgeTableExists bool) string {
	var b strings.Builder
	if inetTableExists {
		b.WriteString("delete table inet " + host.NftTable + "\n")
	}
	if bridgeTableExists {
		b.WriteString("delete table bridge " + nftBridge + "\n")
	}
	b.WriteString("table ip " + nftNAT + "\ndelete table ip " + nftNAT + "\n")
	b.WriteString(snapshot)
	return b.String()
}

func activateFirewall(root, snapshot string, request *controlv1.FirewallReconcileRequest) error {
	if err := loadBridgeSysctls(root); err != nil {
		return err
	}
	unavailable := errors.New("nftables is unavailable.")
	currentInet, err := output("nft", "list", "table", "inet", host.NftTable)
	if err != nil {
		return unavailable
	}
	currentBridge, err := output("nft", "list", "table", "bridge", nftBridge)
	if err != nil {
		return unavailable
	}
	currentNAT, err := output("nft", "list", "table", "ip", nftNAT)
	if err != nil {
		return unavailable
	}
	inetTableExists := currentInet.Success
	bridgeTableExists := currentBridge.Success
	lastGood := host.StatePath(root, "firewall.last-good.nft")
	if inetTableExists || bridgeTableExists {
		lastGoodSnapshot := slices.Concat(currentInet.Stdout, currentBridge.Stdout)
		if currentNAT.Success {
			lastGoodSnapshot = append(lastGoodSnapshot, currentNAT.Stdout...)
		}
		if err := host.AtomicWrite(lastGood, lastGoodSnapshot, 0o600); err != nil {
			return err
		}
	}
	transactionPath := host.StatePath(root, "firewall.transaction.nft")
	if err := host.AtomicWrite(transactionPath, []byte(nftTransaction(snapshot, inetTableExists, bridgeTableExists)), 0o600); err != nil {
		return err
	}
	if err := run("The firewall configuration is invalid.", "nft", "--check", "--file", transactionPath); err != nil {
		return err
	}
	deleteTables := fmt.Sprintf("nft delete table inet %s >/dev/null 2>&1 || true; nft delete table bridge %s >/dev/null 2>&1 || true; nft delete table ip %s >/dev/null 2>&1 || true",
		host.NftTable, nftBridge, nftNAT)
	rollback := deleteTables
	if inetTableExists || bridgeTableExists {
		rollback = fmt.Sprintf("%s; nft --file '%s'", deleteTables, lastGood)
	}
	if err := armRollback("coolify-firewall-rollback", rollback, "The firewall rollback could not be armed."); err != nil {
		return err
	}
	activated := run("The firewall configuration could not be activated.", "nft", "--file", transactionPath)
	if activated == nil {
		activated = run("The Coolify firewall table is not active.", "nft", "list", "table", "inet", host.NftTable)
	}
	if activated == nil {
		activated = run("The Coolify bridge firewall table is not active.", "nft", "list", "table", "bridge", nftBridge)
	}
	if activated == nil && request.GetFluxProbeHost() != "" {
		activated = run("Flux connectivity validation failed.", "ping", "-c", "1", "-W", "5", request.GetFluxProbeHost())
	}
	if activated != nil {
		rolledBack := run("Firewall rollback failed.", "systemctl", rollbackStartArguments("coolify-firewall-rollback.service")...)
		status("systemctl", "stop", "coolify-firewall-rollback.timer")
		if rolledBack != nil {
			return errors.New("Firewall activation and rollback failed.")
		}
		return activated
	}
	if err := run("The firewall rollback could not be cancelled.", "systemctl", "stop", "coolify-firewall-rollback.timer"); err != nil {
		return err
	}
	if err := host.AtomicWrite(lastGood, []byte(snapshot), 0o600); err != nil {
		return err
	}
	removeLegacyMeshNAT(request.GetWireguardInterface(), request.GetWorkloadCidrs())
	return nil
}

// loadBridgeSysctls writes the persistent forwarding settings and loads them.
// br_netfilter is not loaded at boot, so the bridge setting must be applied
// again after a reboot.
func loadBridgeSysctls(root string) error {
	path := filepath.Join(root, bridgeSysctlFile)
	if err := host.AtomicWrite(path, []byte("net.ipv4.ip_forward=1\nnet.bridge.bridge-nf-call-iptables=1\n"), 0o644); err != nil {
		return err
	}
	if !isHost(root) {
		return nil
	}
	if err := run("The bridge firewall module could not be loaded.", "modprobe", "br_netfilter"); err != nil {
		return err
	}
	return run("The bridge firewall settings could not be activated.", "sysctl", "--load", path)
}

// removeLegacyMeshNAT removes the iptables exemption of older Sentinel
// versions. It had no effect on Netavark's nftables rules.
func removeLegacyMeshNAT(iface string, workloadCIDRs []string) {
	for _, cidr := range workloadCIDRs {
		runBestEffort("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-o", iface, "-j", "RETURN")
	}
}

func inspectFirewall(root string, expectedRevision uint64, expectedHash string) *controlv1.FirewallInspectResult {
	state, hasState := readStateFile(host.StatePath(root, "firewall.state"))
	tablesActive := firewallTablesActive(root)
	// The reverse zones follow the workload subnets, so the firewall
	// reconcile repairs them.
	drifted := !firewallCurrent(root) ||
		len(staleDiscoveryResolvers(root)) > 0 ||
		!hasState || state.revision != expectedRevision || state.hash != expectedHash
	return &controlv1.FirewallInspectResult{
		AppliedRevision:   state.revision,
		ConfigurationHash: state.hash,
		Drifted:           drifted,
		Table:             host.NftTable,
		IngressEnforced:   tablesActive,
	}
}

// firewallCurrent reports whether the tables are loaded and have the mesh
// NAT chain, and whether the NAT table of the published ports is loaded
// exactly when the applied snapshot has one. A table that an older Sentinel
// loaded has no mesh NAT chain; it counts as drifted.
func firewallCurrent(root string) bool {
	return firewallTablesActive(root) &&
		(!isHost(root) ||
			(quietStatus("nft", "list", "chain", "inet", host.NftTable, meshNATChain) &&
				quietStatus("nft", "list", "table", "ip", nftNAT) == snapshotPublishesPorts(root)))
}

func snapshotPublishesPorts(root string) bool {
	snapshot, err := readString(host.StatePath(root, "firewall.nft"))
	return err == nil && strings.Contains(snapshot, "table ip "+nftNAT+" {")
}

func firewallTablesActive(root string) bool {
	return !isHost(root) ||
		(status("nft", "list", "table", "inet", host.NftTable) &&
			status("nft", "list", "table", "bridge", nftBridge))
}

func firewallState(revision uint64, configurationHash string) *controlv1.FirewallInspectResult {
	return &controlv1.FirewallInspectResult{
		AppliedRevision:   revision,
		ConfigurationHash: configurationHash,
		Table:             host.NftTable,
		IngressEnforced:   true,
	}
}
