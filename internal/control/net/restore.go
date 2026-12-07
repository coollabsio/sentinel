package net

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
)

// appliedNetwork is the cluster network state that Coolify already applied
// to this Node, read from the files Sentinel keeps. A boot restore
// re-activates only this state.
type appliedNetwork struct {
	wireguard []appliedWireguard
	firewall  *appliedFirewall
	corrosion *appliedCorrosion
	ingress   *appliedIngress
	// problems are applied state that exists but could not be read; the
	// restore is incomplete.
	problems []string
}

func (a appliedNetwork) isEmpty() bool {
	return len(a.wireguard) == 0 && a.firewall == nil && a.corrosion == nil && a.ingress == nil && len(a.problems) == 0
}

type appliedWireguard struct {
	iface         string
	address       string
	peerAddresses []string
}

type appliedFirewall struct {
	wireguardInterface string
	workloadCIDRs      []string
}

type appliedCorrosion struct {
	unitsCurrent     bool
	dnsUnitInstalled bool
}

type appliedIngress struct {
	unitCurrent bool
}

// liveNetwork is what is live on the host right now.
type liveNetwork struct {
	linksUp           []string
	inetTableExists   bool
	bridgeTableExists bool
	corrosionActive   bool
}

type restoreStepKind int

const (
	stepBridgeSysctls restoreStepKind = iota
	stepLoadFirewall
	stepWireguardUp
	stepDiscoveryResolver
	stepRefreshCorrosionUnits
	stepRestartCorrosion
	stepStartDiscoveryDNS
	stepRefreshIngressUnit
	stepStartIngress
)

var restoreStepNames = [...]string{
	"BridgeSysctls", "LoadFirewall", "WireguardUp", "DiscoveryResolver", "RefreshCorrosionUnits",
	"RestartCorrosion", "StartDiscoveryDns", "RefreshIngressUnit", "StartIngress",
}

func (k restoreStepKind) String() string { return restoreStepNames[k] }

// restoreStep is one network restore step. The fields after kind belong to
// LoadFirewall (the table flags) and to WireguardUp and DiscoveryResolver
// (the link).
type restoreStep struct {
	kind              restoreStepKind
	inetTableExists   bool
	bridgeTableExists bool
	iface             string
	address           string
	peerAddresses     []string
}

// readAppliedNetwork reads the applied network under root. ingress is the
// ingress unit, or nil to leave the ingress out.
func readAppliedNetwork(root string, ingress control.IngressUnit) appliedNetwork {
	var applied appliedNetwork
	var interfaces []string
	if entries, err := os.ReadDir(host.StatePath(root, "")); err == nil {
		for _, entry := range entries {
			name, ok := strings.CutSuffix(entry.Name(), ".state")
			if ok && name != "firewall" && validateInterface(name) == nil {
				interfaces = append(interfaces, name)
			}
		}
	}
	slices.Sort(interfaces)
	for _, iface := range interfaces {
		configPath := filepath.Join(root, "etc/wireguard", iface+".conf")
		if !exists(configPath) {
			continue
		}
		config, err := readString(configPath)
		if err != nil {
			err = errors.New("The WireGuard configuration could not be read.")
		}
		var address string
		var peers []string
		if err == nil {
			address, peers, err = parseWireguardConfig(config)
		}
		if err != nil {
			applied.problems = append(applied.problems, iface+": "+err.Error())
			continue
		}
		applied.wireguard = append(applied.wireguard, appliedWireguard{iface: iface, address: address, peerAddresses: peers})
	}

	if exists(host.StatePath(root, "firewall.state")) {
		snapshot, err := readString(host.StatePath(root, "firewall.last-good.nft"))
		switch {
		case err == nil:
			if firewall := parseFirewallSnapshot(snapshot); firewall != nil {
				applied.firewall = firewall
			} else {
				applied.problems = append(applied.problems, "The firewall snapshot does not describe the workload networks.")
			}
		case errors.Is(err, fs.ErrNotExist):
		default:
			applied.problems = append(applied.problems, "The firewall snapshot could not be read.")
		}
	}

	unitPath := filepath.Join(root, "etc/systemd/system/corrosion.service")
	if exists(filepath.Join(root, "etc/corrosion/config.toml")) && exists(unitPath) {
		dnsUnitPath := filepath.Join(root, "etc/systemd/system/coolify-discovery-dns.service")
		dnsUnitInstalled := exists(dnsUnitPath)
		dnsUnitCurrent := true
		if dnsUnitInstalled {
			if expected, ok := expectedDNSUnit(root); ok {
				dnsUnitCurrent = fileEquals(dnsUnitPath, []byte(expected))
			}
		}
		applied.corrosion = &appliedCorrosion{
			unitsCurrent:     dnsUnitCurrent && fileEquals(unitPath, []byte(corrosionUnit)),
			dnsUnitInstalled: dnsUnitInstalled,
		}
	}

	if ingress != nil && ingress.Enabled() {
		applied.ingress = &appliedIngress{
			unitCurrent: fileEquals(filepath.Join(root, host.IngressUnitFile), []byte(ingress.Unit())),
		}
	}
	return applied
}

func expectedDNSUnit(root string) (string, bool) {
	owner, err := readString(filepath.Join(root, ownerFile))
	if err != nil {
		return "", false
	}
	unit, err := corrosionDNSUnit(strings.TrimSpace(owner))
	return unit, err == nil
}

// parseWireguardConfig reads the address and peer addresses from a rendered
// WireGuard configuration, never the keys.
func parseWireguardConfig(config string) (string, []string, error) {
	address, hasAddress := "", false
	var peers []string
	for _, line := range lines(config) {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Address":
			address, hasAddress = strings.TrimSpace(value), true
		case "AllowedIPs":
			for _, cidr := range strings.Split(value, ",") {
				if cidr = strings.TrimSpace(cidr); validIPv4CIDR(cidr) {
					peers = append(peers, cidr)
				}
			}
		}
	}
	if !hasAddress || !strings.HasSuffix(address, "/32") || !validIPv4CIDR(address) {
		return "", nil, errors.New("The WireGuard configuration has no valid address.")
	}
	return address, peers, nil
}

// parseFirewallSnapshot recovers the WireGuard interface and workload CIDRs
// from a firewall snapshot, both as rendered here and as printed by
// `nft list table`.
func parseFirewallSnapshot(snapshot string) *appliedFirewall {
	_, rest, found := strings.Cut(snapshot, "iifname \"")
	if !found {
		return nil
	}
	iface, _, found := strings.Cut(rest, "\"")
	if !found || validateInterface(iface) != nil {
		return nil
	}
	_, rest, found = strings.Cut(snapshot, "set workload_networks")
	if !found {
		return nil
	}
	_, rest, found = strings.Cut(rest, "elements = {")
	if !found {
		return nil
	}
	elements, _, found := strings.Cut(rest, "}")
	if !found {
		return nil
	}
	var cidrs []string
	for _, token := range strings.FieldsFunc(elements, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if !strings.Contains(token, "/") {
			token += "/32"
		}
		if validIPv4CIDR(token) {
			cidrs = append(cidrs, token)
		}
	}
	cidrs = sortedUnique(cidrs)
	if len(cidrs) == 0 {
		return nil
	}
	return &appliedFirewall{wireguardInterface: iface, workloadCIDRs: cidrs}
}

// observeLiveNetwork observes the live host. Outside the host root
// everything counts as live, as the reconcilers treat a test root.
func observeLiveNetwork(root string, applied appliedNetwork) liveNetwork {
	if !isHost(root) {
		live := liveNetwork{inetTableExists: true, bridgeTableExists: true, corrosionActive: true}
		for _, wireguard := range applied.wireguard {
			live.linksUp = append(live.linksUp, wireguard.iface)
		}
		return live
	}
	var live liveNetwork
	for _, wireguard := range applied.wireguard {
		if quietStatus("ip", "link", "show", "dev", wireguard.iface) {
			live.linksUp = append(live.linksUp, wireguard.iface)
		}
	}
	live.inetTableExists = applied.firewall != nil && quietStatus("nft", "list", "table", "inet", host.NftTable)
	live.bridgeTableExists = applied.firewall != nil && quietStatus("nft", "list", "table", "bridge", nftBridge)
	live.corrosionActive = applied.corrosion != nil && quietStatus("systemctl", "is-active", "--quiet", "corrosion.service")
	return live
}

// restorePlan are the network restore steps. All of them run before the
// workloads restart.
func restorePlan(applied appliedNetwork, live liveNetwork) []restoreStep {
	var plan []restoreStep
	if applied.firewall != nil {
		plan = append(plan, restoreStep{kind: stepBridgeSysctls})
		if !(live.inetTableExists && live.bridgeTableExists) {
			plan = append(plan, restoreStep{kind: stepLoadFirewall, inetTableExists: live.inetTableExists, bridgeTableExists: live.bridgeTableExists})
		}
	}
	linkRestored := false
	for _, wireguard := range applied.wireguard {
		if !slices.Contains(live.linksUp, wireguard.iface) {
			linkRestored = true
			plan = append(plan, restoreStep{kind: stepWireguardUp, iface: wireguard.iface, address: wireguard.address})
		}
		// systemd-resolved forgets per-link DNS on reboot, even for a link
		// that is up.
		plan = append(plan, restoreStep{kind: stepDiscoveryResolver, iface: wireguard.iface, address: wireguard.address, peerAddresses: wireguard.peerAddresses})
	}
	if corrosion := applied.corrosion; corrosion != nil {
		if !corrosion.unitsCurrent {
			plan = append(plan, restoreStep{kind: stepRefreshCorrosionUnits})
		}
		// Corrosion binds the WireGuard address, so it must restart once the
		// link is back.
		if linkRestored || !live.corrosionActive {
			plan = append(plan, restoreStep{kind: stepRestartCorrosion})
		}
		if corrosion.dnsUnitInstalled {
			plan = append(plan, restoreStep{kind: stepStartDiscoveryDNS})
		}
	}
	// Caddy starts on boot with its last configuration; this only replaces a
	// unit written by an older Sentinel and starts a unit that gave up.
	if ingress := applied.ingress; ingress != nil {
		if !ingress.unitCurrent {
			plan = append(plan, restoreStep{kind: stepRefreshIngressUnit})
		}
		plan = append(plan, restoreStep{kind: stepStartIngress})
	}
	return plan
}

func (u *unit) applyRestoreStep(step restoreStep) error {
	root := u.root
	switch step.kind {
	case stepBridgeSysctls:
		return loadBridgeSysctls(root)
	case stepRefreshIngressUnit:
		return u.refreshIngressUnit()
	}
	if !isHost(root) {
		return nil
	}
	switch step.kind {
	case stepLoadFirewall:
		if err := restoreFirewallTables(root, step.inetTableExists, step.bridgeTableExists); err != nil {
			return err
		}
		if restore := u.node.Ports.RestoreTransferFirewall; restore != nil {
			restore()
		}
		return nil
	case stepWireguardUp:
		return restoreWireguardLink(step.iface, step.address)
	case stepDiscoveryResolver:
		return configureDiscoveryResolver(root, step.iface, step.address, step.peerAddresses)
	case stepRefreshCorrosionUnits:
		return refreshCorrosionUnits(root)
	case stepRestartCorrosion:
		status("systemctl", "reset-failed", "corrosion.service")
		return run("Corrosion could not restart.", "systemctl", "restart", "corrosion.service")
	case stepStartDiscoveryDNS:
		status("systemctl", "reset-failed", "coolify-discovery-dns.service")
		return run("The Coolify discovery DNS service could not start.", "systemctl", "start", "coolify-discovery-dns.service")
	case stepStartIngress:
		status("systemctl", "reset-failed", host.IngressUnit)
		return run("The Coolify ingress could not start.", "systemctl", "start", host.IngressUnit)
	}
	return nil
}

// refreshIngressUnit rewrites the ingress unit with the current template and
// restarts Caddy with it, so a Node keeps current hardening without Coolify.
func (u *unit) refreshIngressUnit() error {
	ingress := u.node.Ports.Ingress
	if ingress == nil {
		return nil
	}
	unlock := ingress.Lock()
	defer unlock()
	if !ingress.Enabled() {
		return nil
	}
	if err := host.AtomicWrite(filepath.Join(u.root, host.IngressUnitFile), []byte(ingress.Unit()), 0o644); err != nil {
		return err
	}
	if !isHost(u.root) {
		return nil
	}
	if err := run("Systemd could not reload the ingress unit.", "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("The Coolify ingress could not be enabled.", "systemctl", "enable", host.IngressUnit); err != nil {
		return err
	}
	return run("The Coolify ingress could not restart.", "systemctl", "restart", host.IngressUnit)
}

// restoreFirewallTables loads the last known-good snapshot with the same
// transaction activation uses. There is no rollback timer: this is a
// known-good state, not a change.
func restoreFirewallTables(root string, inetTableExists, bridgeTableExists bool) error {
	snapshot, err := readString(host.StatePath(root, "firewall.last-good.nft"))
	if err != nil {
		return errors.New("The last good firewall snapshot could not be read.")
	}
	transactionPath := host.StatePath(root, "firewall.transaction.nft")
	if err := host.AtomicWrite(transactionPath, []byte(nftTransaction(snapshot, inetTableExists, bridgeTableExists)), 0o600); err != nil {
		return err
	}
	if err := run("The last good firewall snapshot is invalid.", "nft", "--check", "--file", transactionPath); err != nil {
		return err
	}
	if err := run("The last good firewall snapshot could not be loaded.", "nft", "--file", transactionPath); err != nil {
		return err
	}
	if !firewallTablesActive(root) {
		return errors.New("The Coolify firewall tables are not active after the restore.")
	}
	return nil
}

func restoreWireguardLink(iface, address string) error {
	quietStatus("wg-quick", "down", iface)
	if err := run("WireGuard could not be brought up.", "wg-quick", "up", iface); err != nil {
		return err
	}
	return checkWireguardAddress(iface, address)
}

// refreshCorrosionUnits rewrites the Corrosion units with the current
// templates, so a Node that an older Sentinel joined gets the restart policy
// without Coolify.
func refreshCorrosionUnits(root string) error {
	if err := host.AtomicWrite(filepath.Join(root, "etc/systemd/system/corrosion.service"), []byte(corrosionUnit), 0o644); err != nil {
		return err
	}
	dnsUnitPath := filepath.Join(root, "etc/systemd/system/coolify-discovery-dns.service")
	if exists(dnsUnitPath) {
		if unit, ok := expectedDNSUnit(root); ok {
			if err := host.AtomicWrite(dnsUnitPath, []byte(unit), 0o644); err != nil {
				return err
			}
		}
	}
	if !isHost(root) {
		return nil
	}
	return run("Systemd could not reload the Corrosion units.", "systemctl", "daemon-reload")
}

// restoreNetwork re-activates the applied cluster network after a boot and
// reports whether every step succeeded.
func (u *unit) restoreNetwork() bool {
	complete := true
	applied := readAppliedNetwork(u.root, u.node.Ports.Ingress)
	for _, problem := range applied.problems {
		slog.Warn("applied cluster network state could not be read", "error", problem)
		complete = false
	}
	var plan []restoreStep
	if !applied.isEmpty() {
		plan = restorePlan(applied, observeLiveNetwork(u.root, applied))
	}
	for _, step := range plan {
		if err := u.applyRestoreStep(step); err != nil {
			slog.Warn("a Node boot restore step failed", "step", step.kind.String(), "error", err)
			complete = false
		}
	}
	return complete
}

// clusterMesh is this Node's place in the mesh, from the applied network.
func (u *unit) clusterMesh() (control.ClusterMesh, error) {
	applied := readAppliedNetwork(u.root, u.node.Ports.Ingress)
	if applied.firewall == nil {
		return control.ClusterMesh{}, errors.New("The cluster firewall is not applied on this Node.")
	}
	index := slices.IndexFunc(applied.wireguard, func(w appliedWireguard) bool {
		return w.iface == applied.firewall.wireguardInterface
	})
	if index < 0 {
		return control.ClusterMesh{}, errors.New("The cluster WireGuard interface is not applied on this Node.")
	}
	wireguard := applied.wireguard[index]
	address, ok := strings.CutSuffix(wireguard.address, "/32")
	parsed, valid := host.ParseIPv4(address)
	if !ok || !valid {
		return control.ClusterMesh{}, errors.New("The cluster WireGuard address is invalid.")
	}
	return control.ClusterMesh{
		Interface:     applied.firewall.wireguardInterface,
		Address:       parsed.String(),
		PeerCIDRs:     wireguard.peerAddresses,
		WorkloadCIDRs: applied.firewall.workloadCIDRs,
	}, nil
}
