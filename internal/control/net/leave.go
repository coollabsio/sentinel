package net

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func validateClusterLeave(request *controlv1.ClusterLeaveRequest) error {
	if err := validateInterface(request.GetInterface()); err != nil {
		return err
	}
	if !validIPv4(request.GetOwnerNodeIp()) {
		return errors.New("The Node owner address is invalid.")
	}
	cidrs := request.GetWorkloadCidrs()
	if len(cidrs) > 100 || slices.ContainsFunc(cidrs, func(cidr string) bool { return !validIPv4CIDR(cidr) }) {
		return errors.New("A workload CIDR is invalid.")
	}
	return nil
}

func (u *unit) leaveCluster(request *controlv1.ClusterLeaveRequest) (*controlv1.ClusterLeaveResult, error) {
	if err := validateClusterLeave(request); err != nil {
		return nil, err
	}
	root := u.root
	iface := request.GetInterface()
	// Hold the publisher lock so no endpoint publish can run between
	// withdrawing this Node's rows and removing the identity files that
	// enable publishing.
	u.publisher.Lock()
	defer u.publisher.Unlock()
	// The ingress uses the cluster network, so it leaves with it. Its routes
	// in Corrosion stay: they belong to the cluster, not to this Node.
	if ingress := u.node.Ports.Ingress; ingress != nil {
		unlock := ingress.Lock()
		err := ingress.Remove()
		unlock()
		if err != nil {
			return nil, err
		}
	}

	if isHost(root) {
		if err := withdrawEndpoints(request.GetOwnerNodeIp()); err != nil {
			slog.Warn("could not withdraw this Node's discovery endpoints before leaving the cluster", "error", err)
		} else {
			// Give Corrosion a moment to broadcast the deletion before it
			// stops; rows that do not propagate expire within the TTL.
			time.Sleep(2 * time.Second)
		}
		runBestEffort("resolvectl", "revert", iface)
		for _, unit := range []string{"coolify-discovery-dns.service", "corrosion.service"} {
			runBestEffort("systemctl", "disable", "--now", unit)
		}
		runBestEffort("wg-quick", "down", iface)
		runBestEffort("nft", "delete", "table", "inet", host.NftTable)
		runBestEffort("nft", "delete", "table", "bridge", nftBridge)
		runBestEffort("nft", "delete", "table", "ip", nftNAT)
		runBestEffort("nft", "delete", "table", "ip", nftLocalPorts)
		removeLegacyMeshNAT(iface, request.GetWorkloadCidrs())
	}

	managedFiles := []string{
		filepath.Join(root, "etc/wireguard", iface+".conf"),
		host.StatePath(root, iface+".state"),
		host.StatePath(root, iface+".last-good.conf"),
		host.StatePath(root, iface+".key"),
		host.StatePath(root, "firewall.state"),
		host.StatePath(root, localPortsContextFile),
		host.StatePath(root, "firewall.nft"),
		host.StatePath(root, "firewall.last-good.nft"),
		host.StatePath(root, "firewall.transaction.nft"),
		filepath.Join(root, "etc/corrosion/config.toml"),
		filepath.Join(root, schemaFile),
		filepath.Join(root, ownerFile),
		filepath.Join(root, nodeNameFile),
		filepath.Join(root, discoveryReverseZonesFile),
		filepath.Join(root, "etc/corrosion/coolify-cluster-id"),
		filepath.Join(root, "etc/corrosion/coolify-peer-count"),
		filepath.Join(root, "etc/systemd/system/corrosion.service"),
		filepath.Join(root, "etc/systemd/system/coolify-discovery-dns.service"),
	}
	for _, path := range managedFiles {
		if removeFile(path) != nil {
			return nil, errors.New("A managed cluster network file could not be removed.")
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "var/lib/corrosion")); err != nil {
		return nil, errors.New("The Corrosion state could not be removed.")
	}
	if isHost(root) {
		if err := run("Systemd could not reload after cluster cleanup.", "systemctl", "daemon-reload"); err != nil {
			return nil, err
		}
		if status("ip", "link", "show", "dev", iface) {
			return nil, errors.New("The WireGuard interface is still active after cleanup.")
		}
	}
	return &controlv1.ClusterLeaveResult{
		WireguardRemoved: true,
		FirewallRemoved:  true,
		DiscoveryRemoved: true,
		ResolverReverted: true,
	}, nil
}
