package net

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// validateInterface accepts a Linux interface name that is safe in a path
// and a command line.
func validateInterface(value string) error {
	if value == "" || len(value) > 15 || value[0] == '-' || value[0] == '.' {
		return errors.New("The WireGuard interface is invalid.")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !isASCIIAlphanumeric(c) && c != '_' && c != '.' && c != '-' {
			return errors.New("The WireGuard interface is invalid.")
		}
	}
	return nil
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validateWireguard(request *controlv1.WireguardReconcileRequest) error {
	if err := validateInterface(request.GetInterface()); err != nil {
		return err
	}
	probe := request.GetFluxProbeHost()
	if request.GetListenPort() == 0 ||
		request.GetListenPort() > 65_535 ||
		request.GetRevision() == 0 ||
		!strings.HasSuffix(request.GetAddress(), "/32") ||
		!validIPv4CIDR(request.GetAddress()) ||
		len(request.GetPeers()) > 99 ||
		(probe != "" && (!safeConfigValue(probe) || strings.HasPrefix(probe, "-"))) {
		return errors.New("The WireGuard configuration is invalid.")
	}
	for _, peer := range request.GetPeers() {
		allowed := peer.GetAllowedIps()
		invalidAllowed := slices.ContainsFunc(allowed, func(cidr string) bool { return !validIPv4CIDR(cidr) })
		if !safeConfigValue(peer.GetPublicKey()) ||
			!safeConfigValue(peer.GetEndpoint()) ||
			len(allowed) == 0 ||
			len(allowed) > 128 ||
			invalidAllowed ||
			peer.GetPersistentKeepaliveSeconds() > 300 {
			return errors.New("A WireGuard peer is invalid.")
		}
	}
	return nil
}

// safeConfigValue is a single-line wg-quick value: no white space or control
// characters, so a value can never start another configuration line.
func safeConfigValue(value string) bool {
	if value == "" || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func renderWireguard(request *controlv1.WireguardReconcileRequest, privateKey string) (string, error) {
	if err := validateWireguard(request); err != nil {
		return "", err
	}
	if strings.TrimSpace(privateKey) == "" || strings.Contains(privateKey, "\n") {
		return "", errors.New("The WireGuard private key is invalid.")
	}
	peers := slices.Clone(request.GetPeers())
	slices.SortStableFunc(peers, func(a, b *controlv1.WireguardPeer) int {
		return slices.Compare(a.GetAllowedIps(), b.GetAllowedIps())
	})
	var out strings.Builder
	fmt.Fprintf(&out, "[Interface]\nAddress = %s\nListenPort = %d\nPrivateKey = %s\n\n",
		request.GetAddress(), request.GetListenPort(), strings.TrimSpace(privateKey))
	for _, peer := range peers {
		fmt.Fprintf(&out, "[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n\n",
			peer.GetPublicKey(), peer.GetEndpoint(), strings.Join(peer.GetAllowedIps(), ", "), peer.GetPersistentKeepaliveSeconds())
	}
	return out.String(), nil
}

func ensureKey(root, iface string) (string, error) {
	return ensureKeyWithBinary(root, iface, "wg")
}

func ensureKeyWithBinary(root, iface, wireguard string) (string, error) {
	if err := validateInterface(iface); err != nil {
		return "", err
	}
	dir := filepath.Join(root, "etc/coolify/network")
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return "", errors.New("The key directory could not be created.")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", errors.New("The key directory permissions could not be set.")
	}
	path := filepath.Join(dir, iface+".key")
	if !exists(path) {
		generated, err := output(wireguard, "genkey")
		if err != nil {
			return "", errors.New("WireGuard is unavailable.")
		}
		if !generated.Success {
			return "", errors.New("WireGuard could not generate a key.")
		}
		if err := host.AtomicWrite(path, generated.Stdout, 0o600); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return "", errors.New("The key permissions could not be set.")
	}
	private, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("The private key could not be read.")
	}
	var stdout bytes.Buffer
	cmd := exec.Command(wireguard, "pubkey")
	cmd.Stdout = &stdout
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", errors.New("WireGuard input is unavailable.")
	}
	if err := cmd.Start(); err != nil {
		return "", errors.New("WireGuard is unavailable.")
	}
	if _, err := stdin.Write(private); err != nil {
		stdin.Close()
		go cmd.Wait()
		return "", errors.New("WireGuard key input failed.")
	}
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		return "", errors.New("WireGuard public key generation failed.")
	}
	if !utf8.Valid(stdout.Bytes()) {
		return "", errors.New("WireGuard returned an invalid public key.")
	}
	return strings.TrimSpace(stdout.String()), nil
}

// appliedState is the revision and configuration hash in a state file.
type appliedState struct {
	revision uint64
	hash     string
}

func readStateFile(path string) (appliedState, bool) {
	contents, err := readString(path)
	if err != nil {
		return appliedState{}, false
	}
	revision, hash, found := strings.Cut(strings.TrimSpace(contents), " ")
	if !found {
		return appliedState{}, false
	}
	parsed, ok := parseUint(revision, 64)
	if !ok {
		return appliedState{}, false
	}
	return appliedState{revision: parsed, hash: hash}, true
}

func readAppliedState(root, iface string) (appliedState, bool) {
	return readStateFile(host.StatePath(root, iface+".state"))
}

func stagedWireguardPath(root, iface string) string {
	return filepath.Join(root, "etc/wireguard/.coolify-stage", iface+".conf")
}

func inspectWireguard(root, iface string, expectedRevision uint64, expectedHash string) *controlv1.WireguardInspectResult {
	applied, hasApplied := readAppliedState(root, iface)
	var observed *controlv1.WireguardInspectResult
	if isHost(root) {
		if dump, err := output("wg", "show", iface, "dump"); err == nil && dump.Success {
			observed, _ = parseWireguardDump(iface, dump.Stdout)
		}
	}
	result := &controlv1.WireguardInspectResult{
		Interface:         iface,
		AppliedRevision:   applied.revision,
		ConfigurationHash: applied.hash,
		Drifted:           !hasApplied || applied.revision != expectedRevision || applied.hash != expectedHash,
	}
	if observed != nil {
		result.PublicKey = observed.PublicKey
		result.ListenPort = observed.ListenPort
		result.Peers = observed.Peers
	}
	return result
}

func parseWireguardDump(iface string, dump []byte) (*controlv1.WireguardInspectResult, error) {
	if !utf8.Valid(dump) {
		return nil, errors.New("WireGuard returned invalid state.")
	}
	rows := lines(string(dump))
	if len(rows) == 0 {
		return nil, errors.New("WireGuard returned no interface state.")
	}
	interfaceFields := strings.Split(rows[0], "\t")
	if len(interfaceFields) < 4 {
		return nil, errors.New("WireGuard returned incomplete interface state.")
	}
	listenPort, ok := parseUint(interfaceFields[2], 32)
	if !ok {
		return nil, errors.New("WireGuard returned an invalid listen port.")
	}
	peers := []*controlv1.WireguardPeerState{}
	for _, line := range rows[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			return nil, errors.New("WireGuard returned incomplete peer state.")
		}
		handshake, _ := parseInt(fields[4])
		peers = append(peers, &controlv1.WireguardPeerState{
			PublicKey:                  fields[0],
			Endpoint:                   fields[2],
			AllowedIps:                 strings.Split(fields[3], ","),
			LatestHandshakeUnixSeconds: handshake,
		})
	}
	return &controlv1.WireguardInspectResult{
		Interface:  iface,
		PublicKey:  interfaceFields[1],
		ListenPort: uint32(listenPort),
		Peers:      peers,
	}, nil
}

func wireguardStateMatches(request *controlv1.WireguardReconcileRequest, observed *controlv1.WireguardInspectResult) bool {
	if observed.GetInterface() != request.GetInterface() ||
		observed.GetPublicKey() == "" ||
		observed.GetListenPort() != request.GetListenPort() ||
		len(observed.GetPeers()) != len(request.GetPeers()) {
		return false
	}
	for _, expected := range request.GetPeers() {
		want := slices.Sorted(slices.Values(expected.GetAllowedIps()))
		if !slices.ContainsFunc(observed.GetPeers(), func(peer *controlv1.WireguardPeerState) bool {
			return peer.GetPublicKey() == expected.GetPublicKey() &&
				slices.Equal(slices.Sorted(slices.Values(peer.GetAllowedIps())), want)
		}) {
			return false
		}
	}
	return true
}

func validateLiveWireguard(request *controlv1.WireguardReconcileRequest) error {
	dump, err := output("wg", "show", request.GetInterface(), "dump")
	if err != nil || !dump.Success {
		return errors.New("WireGuard health validation failed.")
	}
	observed, err := parseWireguardDump(request.GetInterface(), dump.Stdout)
	if err != nil {
		return err
	}
	if !wireguardStateMatches(request, observed) {
		return errors.New("WireGuard does not match the expected peer state.")
	}
	return checkWireguardAddress(request.GetInterface(), request.GetAddress())
}

// checkWireguardAddress checks that the link has address ("a.b.c.d/32").
func checkWireguardAddress(iface, address string) error {
	shown, err := output("ip", "-4", "-o", "address", "show", "dev", iface)
	if err != nil {
		return errors.New("WireGuard address validation failed.")
	}
	if !shown.Success || !strings.Contains(host.Lossy(shown.Stdout), "inet "+address) {
		return errors.New("WireGuard does not have the expected address.")
	}
	return nil
}

func reconcileWireguard(root string, request *controlv1.WireguardReconcileRequest) (*controlv1.WireguardReconcileResult, error) {
	if err := validateWireguard(request); err != nil {
		return nil, err
	}
	iface := request.GetInterface()
	keyPath := filepath.Join(root, "etc/coolify/network", iface+".key")
	publicKey := ""
	if isHost(root) {
		var err error
		if publicKey, err = ensureKey(root, iface); err != nil {
			return nil, err
		}
	}
	privateKey, err := readString(keyPath)
	if err != nil {
		return nil, errors.New("The WireGuard private key is missing.")
	}
	config, err := renderWireguard(request, strings.TrimSpace(privateKey))
	if err != nil {
		return nil, err
	}
	configurationHash := host.Hash([]byte(config))
	prior, hasPrior := readAppliedState(root, iface)
	configPath := filepath.Join(root, "etc/wireguard", iface+".conf")
	statePath := host.StatePath(root, iface+".state")
	state := func() *controlv1.WireguardInspectResult {
		if isHost(root) {
			return inspectWireguard(root, iface, request.GetRevision(), configurationHash)
		}
		return wireguardState(request, publicKey, configurationHash)
	}
	unchanged := hasPrior && prior.hash == configurationHash &&
		(prior.revision == request.GetRevision() ||
			(fileEquals(configPath, []byte(config)) && (!isHost(root) || validateLiveWireguard(request) == nil)))
	if unchanged && firewallTablesActive(root) {
		// A new revision with the same configuration, such as a firewall-only
		// change, keeps the link: `wg-quick down` would cut the mesh.
		if prior.revision != request.GetRevision() {
			if err := host.AtomicWrite(statePath, fmt.Appendf(nil, "%d %s\n", request.GetRevision(), configurationHash), 0o600); err != nil {
				return nil, err
			}
		}
		return &controlv1.WireguardReconcileResult{State: state(), Changed: false, RollbackCancelled: true}, nil
	}

	lastGoodPath := host.StatePath(root, iface+".last-good.conf")
	hadCurrent := exists(configPath)
	if hadCurrent {
		old, err := os.ReadFile(configPath)
		if err != nil {
			return nil, errors.New("The current WireGuard configuration could not be read.")
		}
		if err := host.AtomicWrite(lastGoodPath, old, 0o600); err != nil {
			return nil, err
		}
	}
	stagedPath := stagedWireguardPath(root, iface)
	if err := host.AtomicWrite(stagedPath, []byte(config), 0o600); err != nil {
		return nil, err
	}
	if isHost(root) {
		if err := activateWireguard(root, request, stagedPath, configPath, lastGoodPath, hadCurrent); err != nil {
			return nil, err
		}
	} else if err := os.Rename(stagedPath, configPath); err != nil {
		return nil, errors.New("The staged WireGuard configuration could not be activated.")
	}
	if err := host.AtomicWrite(lastGoodPath, []byte(config), 0o600); err != nil {
		return nil, err
	}
	if err := host.AtomicWrite(statePath, fmt.Appendf(nil, "%d %s\n", request.GetRevision(), configurationHash), 0o600); err != nil {
		return nil, err
	}
	return &controlv1.WireguardReconcileResult{State: state(), Changed: true, RollbackCancelled: true}, nil
}

func wireguardState(request *controlv1.WireguardReconcileRequest, publicKey, configurationHash string) *controlv1.WireguardInspectResult {
	peers := make([]*controlv1.WireguardPeerState, 0, len(request.GetPeers()))
	for _, peer := range request.GetPeers() {
		peers = append(peers, &controlv1.WireguardPeerState{
			PublicKey:  peer.GetPublicKey(),
			Endpoint:   peer.GetEndpoint(),
			AllowedIps: slices.Clone(peer.GetAllowedIps()),
		})
	}
	return &controlv1.WireguardInspectResult{
		Interface:         request.GetInterface(),
		PublicKey:         publicKey,
		ListenPort:        request.GetListenPort(),
		Peers:             peers,
		AppliedRevision:   request.GetRevision(),
		ConfigurationHash: configurationHash,
	}
}

func rollbackStartArguments(unit string) []string {
	return []string{"start", "--wait", unit}
}

// armRollback arms a transient rollback that runs script after 60 seconds
// unless its timer is stopped. A unit with the same name left by an earlier
// attempt would make systemd-run fail on every later attempt, so it is
// cleared first, and --collect keeps a failed rollback from staying loaded.
func armRollback(unit, script, failure string) error {
	service := unit + ".service"
	timer := unit + ".timer"
	runBestEffort("systemctl", "stop", timer)
	runBestEffort("systemctl", "reset-failed", service, timer)
	return run(failure, "systemd-run", "--unit", unit, "--collect", "--on-active=60s", "/bin/sh", "-c", script)
}

func peerAddresses(request *controlv1.WireguardReconcileRequest) []string {
	var addresses []string
	for _, peer := range request.GetPeers() {
		addresses = append(addresses, peer.GetAllowedIps()...)
	}
	return addresses
}

func activateWireguard(root string, request *controlv1.WireguardReconcileRequest, stagedPath, configPath, lastGoodPath string, hadCurrent bool) error {
	iface := request.GetInterface()
	if err := run("WireGuard validation failed.", "wg-quick", "strip", stagedPath); err != nil {
		return err
	}
	rollbackUnit := "coolify-network-rollback-" + iface
	var rollbackCommand string
	if hadCurrent {
		rollbackCommand = fmt.Sprintf("cp '%s' '%s' && (wg-quick down '%s' >/dev/null 2>&1 || true) && wg-quick up '%s'",
			lastGoodPath, configPath, iface, iface)
	} else {
		rollbackCommand = fmt.Sprintf("wg-quick down '%s' >/dev/null 2>&1 || true; rm -f '%s'", iface, configPath)
	}
	if err := armRollback(rollbackUnit, rollbackCommand, "The WireGuard rollback could not be armed."); err != nil {
		return err
	}
	if err := os.Rename(stagedPath, configPath); err != nil {
		return errors.New("The staged WireGuard configuration could not be activated.")
	}
	runBestEffort("wg-quick", "down", iface)
	healthy := run("WireGuard activation failed.", "wg-quick", "up", iface)
	if healthy == nil {
		healthy = validateLiveWireguard(request)
	}
	if healthy == nil && request.GetFluxProbeHost() != "" {
		healthy = run("Flux connectivity validation failed.", "ping", "-c", "1", "-W", "5", request.GetFluxProbeHost())
	}
	if healthy == nil {
		healthy = configureDiscoveryResolver(root, iface, request.GetAddress(), peerAddresses(request))
	}
	if healthy != nil {
		rollback := run("WireGuard rollback failed.", "systemctl", rollbackStartArguments(rollbackUnit+".service")...)
		if rollback == nil {
			rollback = configureDiscoveryResolver(root, iface, request.GetAddress(), peerAddresses(request))
		}
		status("systemctl", "stop", rollbackUnit+".timer")
		if rollback != nil {
			return errors.New("WireGuard activation and rollback failed.")
		}
		return errors.New("WireGuard activation failed and rollback was requested.")
	}
	return run("The WireGuard rollback could not be cancelled.", "systemctl", "stop", rollbackUnit+".timer")
}
