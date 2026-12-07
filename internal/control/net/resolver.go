package net

import (
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
)

// discoveryReverseZonesFile holds the reverse zones of the discovery DNS,
// one name on each line. The discovery DNS reads it next to the Corrosion
// configuration.
const discoveryReverseZonesFile = "etc/corrosion/coolify-reverse-zones"

// discoveryReverseZones are the reverse zones that the discovery DNS answers:
// the mesh addresses of this Node and its peers, and the workload subnets of
// the cluster. systemd-resolved routes exactly these zones to the discovery
// DNS, and the discovery DNS forwards every other reverse name, so a forward
// never comes back.
func discoveryReverseZones(address string, peerAddresses, workloadCIDRs []string) []string {
	var zones []string
	for _, cidr := range slices.Concat(peerAddresses, []string{address}, workloadCIDRs) {
		zones = append(zones, reverseDNSZones(cidr)...)
	}
	return sortedUnique(zones)
}

// reverseDNSZones are the in-addr.arpa zones that cover a CIDR and nothing
// else. A prefix inside an octet gives one zone for each value of that
// octet, at most 128.
func reverseDNSZones(cidr string) []string {
	address, prefixText, found := strings.Cut(cidr, "/")
	if !found {
		address, prefixText = cidr, "32"
	}
	addr, ok := host.ParseIPv4(address)
	prefix, prefixOK := parseUint(prefixText, 32)
	if !ok || !prefixOK || prefix < 1 || prefix > 32 {
		return nil
	}
	labels := (prefix + 7) / 8
	zoneBits := labels * 8
	octets := addr.As4()
	network := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	network &= ^uint32(0) << (32 - prefix)
	var zones []string
	for index := uint32(0); index < 1<<(zoneBits-prefix); index++ {
		value := network | index<<(32-zoneBits)
		parts := make([]string, 0, labels)
		for i := int(labels) - 1; i >= 0; i-- {
			parts = append(parts, strconv.Itoa(int(byte(value>>(24-8*i)))))
		}
		zones = append(zones, strings.Join(parts, ".")+".in-addr.arpa")
	}
	return zones
}

func discoveryResolverCommands(iface, address string, reverseZones []string) ([][]string, error) {
	if err := validateInterface(iface); err != nil {
		return nil, err
	}
	bind, ok := host.ParseIPv4(strings.TrimSuffix(address, "/32"))
	if !ok || bind.IsUnspecified() {
		return nil, errors.New("The discovery DNS address is invalid.")
	}
	domain := []string{"domain", iface, "~coolify.internal"}
	for _, zone := range reverseZones {
		domain = append(domain, "~"+zone)
	}
	return [][]string{{"dns", iface, bind.String()}, domain}, nil
}

// appliedReverseZones are the reverse zones for the applied network: the
// workload subnets come from the firewall snapshot, because the WireGuard
// configuration has only the subnets of the peers.
func appliedReverseZones(root, address string, peerAddresses []string) []string {
	var workloadCIDRs []string
	if snapshot, err := readString(host.StatePath(root, "firewall.last-good.nft")); err == nil {
		if firewall := parseFirewallSnapshot(snapshot); firewall != nil {
			workloadCIDRs = firewall.workloadCIDRs
		}
	}
	return discoveryReverseZones(address, peerAddresses, workloadCIDRs)
}

func reverseZonesFile(zones []string) string {
	var b strings.Builder
	for _, zone := range zones {
		b.WriteString(zone + "\n")
	}
	return b.String()
}

// configureDiscoveryResolver points systemd-resolved, when it runs, at the
// discovery DNS for the internal zone and the cluster reverse zones, and
// gives the discovery DNS the same reverse zones. While the routing changes,
// the discovery DNS keeps the zones of both the old and the new routing, so
// it never forwards a name that is routed to it.
func configureDiscoveryResolver(root, iface, address string, peerAddresses []string) error {
	zones := appliedReverseZones(root, address, peerAddresses)
	commands, err := discoveryResolverCommands(iface, address, zones)
	if err != nil {
		return err
	}
	zonesPath := filepath.Join(root, discoveryReverseZonesFile)
	if routed, err := readString(zonesPath); err == nil {
		both := sortedUnique(slices.Concat(lines(routed), zones))
		if _, err := host.WriteIfChanged(zonesPath, []byte(reverseZonesFile(both)), 0o644); err != nil {
			return err
		}
	}
	// Without systemd-resolved, only the containers use the discovery DNS:
	// they get it with --dns, and it forwards other names upstream.
	if systemdResolvedActive() {
		for _, arguments := range commands {
			if err := run("The Coolify discovery resolver could not be configured.", "resolvectl", arguments...); err != nil {
				return err
			}
		}
	}
	_, err = host.WriteIfChanged(zonesPath, []byte(reverseZonesFile(zones)), 0o644)
	return err
}

// staleDiscoveryResolvers are the applied WireGuard links whose reverse
// zones are not the zones that the discovery DNS has: the workload subnets
// changed, or an older Sentinel configured the resolver.
func staleDiscoveryResolvers(root string) []appliedWireguard {
	if !isHost(root) {
		return nil
	}
	current, err := readString(filepath.Join(root, discoveryReverseZonesFile))
	var stale []appliedWireguard
	for _, wireguard := range readAppliedNetwork(root, nil).wireguard {
		zones := appliedReverseZones(root, wireguard.address, wireguard.peerAddresses)
		if err != nil || current != reverseZonesFile(zones) {
			stale = append(stale, wireguard)
		}
	}
	return stale
}

func systemdResolvedActive() bool {
	return status("systemctl", "is-active", "--quiet", "systemd-resolved.service")
}

func refreshDiscoveryResolver(root string) error {
	for _, wireguard := range staleDiscoveryResolvers(root) {
		if err := configureDiscoveryResolver(root, wireguard.iface, wireguard.address, wireguard.peerAddresses); err != nil {
			return err
		}
	}
	return nil
}
