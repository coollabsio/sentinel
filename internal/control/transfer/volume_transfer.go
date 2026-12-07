package transfer

// Volume moves between Nodes (decision 0007). The source Node serves its
// volumes read-only with a temporary `rsync --daemon` on its WireGuard
// address (`volume.serve.v1`); the target Node copies them into local volumes
// with the `rsync` client (`volume.receive.v1`).
//
// The `coolify_cluster` input chain drops all traffic from the cluster CIDR
// except a few fixed ports. A transfer port is opened with an element
// `<peer_ip> . <port>` in the set `volume_transfers`, matched by one rule at
// the top of the input chain. The output chain drops all traffic to the
// cluster CIDR as well, so the target Node opens its connection to the source
// with an element in the set `volume_transfer_sources` while a receive pass
// runs. A firewall reconcile replaces the whole table, so it calls
// restoreFirewall. Image transfers use the same port range and sets.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/volumes"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	volumeRuntimeDir   = "run/coolify-volume-transfer"
	nftSet             = "volume_transfers"
	nftSourceSet       = "volume_transfer_sources"
	rsyncUser          = "coolify"
	daemonStartTimeout = 5 * time.Second
	nftTimeout         = 30 * time.Second
	// A finished receive pass stays readable this long.
	receiveRetention  = 24 * time.Hour
	receiveMaxEntries = 256
	errorMaxChars     = 2_000
	// The longest checksum check of one volume. It reads all data on both Nodes.
	verifyTimeout = 6 * time.Hour
	defaultPath   = "/usr/sbin:/usr/bin:/sbin:/bin"
)

func validTransferID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIAlphanumeric(value[i]) && value[i] != '-' {
			return false
		}
	}
	return true
}

func validSecret(value string) bool {
	if len(value) < 32 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIAlphanumeric(value[i]) {
			return false
		}
	}
	return true
}

func digest(value string) [32]byte { return sha256.Sum256([]byte(value)) }

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func transferPort(port uint32) bool {
	return port >= uint32(host.TransferPortFirst) && port <= uint32(host.TransferPortLast)
}

// notFound reports whether a command could not start because its program
// is missing.
func notFound(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist)
}

// parseU64 parses a decimal like Rust's u64::from_str, which takes a
// leading '+'.
func parseU64(value string) (uint64, bool) {
	if strings.HasPrefix(value, "+") {
		value = value[1:]
		if value == "" || value[0] == '+' || value[0] == '-' {
			return 0, false
		}
	}
	number, err := strconv.ParseUint(value, 10, 64)
	return number, err == nil
}

func saturatingAdd(a, b uint64) uint64 {
	if sum := a + b; sum >= a {
		return sum
	}
	return ^uint64(0)
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}

func ensureRsync() error {
	output, err := host.OutputWithTimeout(exec.Command("rsync", "--version"), 10*time.Second)
	switch {
	case err == nil && output.Success:
		return nil
	case err != nil && notFound(err):
		return errors.New("rsync is not installed on this Node.")
	default:
		return errors.New("rsync is not usable on this Node.")
	}
}

// mesh is this Node's place in the cluster mesh.
type mesh struct {
	iface         string
	address       netip.Addr
	peerCIDRs     []string
	workloadCIDRs []string
}

func (u *unit) readMesh() (mesh, error) {
	read := u.node.Ports.ClusterMesh
	if read == nil {
		return mesh{}, errors.New("The cluster firewall is not applied on this Node.")
	}
	cluster, err := read()
	if err != nil {
		return mesh{}, err
	}
	address, ok := host.ParseIPv4(cluster.Address)
	if !ok {
		return mesh{}, errors.New("The cluster WireGuard address is invalid.")
	}
	return mesh{
		iface:         cluster.Interface,
		address:       address,
		peerCIDRs:     cluster.PeerCIDRs,
		workloadCIDRs: cluster.WorkloadCIDRs,
	}, nil
}

// peerNode is the address of another Node: routed to a WireGuard peer, and
// not a workload address.
func (m mesh) peerNode(value string) (netip.Addr, error) {
	address, ok := host.ParseIPv4(value)
	if !ok {
		return netip.Addr{}, errors.New("The peer address is invalid.")
	}
	inAny := func(cidrs []string) bool {
		return slices.ContainsFunc(cidrs, func(cidr string) bool { return host.IPv4InCIDR(value, cidr) })
	}
	if address == m.address || !inAny(m.peerCIDRs) || inAny(m.workloadCIDRs) {
		return netip.Addr{}, errors.New("The peer address is not a Node of this cluster.")
	}
	return address, nil
}

func nft(arguments ...string) (*host.Output, error) {
	output, err := host.OutputWithTimeout(exec.Command("nft", arguments...), nftTimeout)
	if err != nil {
		return nil, errors.New("nftables is unavailable.")
	}
	return output, nil
}

func nftRun(fallback string, arguments ...string) error {
	output, err := nft(arguments...)
	if err != nil {
		return err
	}
	if output.Success {
		return nil
	}
	if message := host.TruncateChars(host.TrimmedLossy(output.Stderr), errorMaxChars); message != "" {
		return errors.New(message)
	}
	return errors.New(fallback)
}

// ensureSet adds set and its rule at the top of chain to the
// `coolify_cluster` table when they are missing. The rule matches the
// interface (iifname or oifname) and the address (saddr or daddr).
func ensureSet(set, chain, ifaceMatch, iface, addressMatch string) error {
	if err := nftRun("The volume transfer firewall set could not be added.",
		"add", "set", "inet", host.NftTable, set, "{ type ipv4_addr . inet_service ; }"); err != nil {
		return err
	}
	listed, err := nft("list", "chain", "inet", host.NftTable, chain)
	if err != nil {
		return err
	}
	if !listed.Success {
		return errors.New("The Coolify firewall table is not active.")
	}
	if strings.Contains(host.Lossy(listed.Stdout), "@"+set) {
		return nil
	}
	return nftRun("The volume transfer firewall rule could not be added.",
		"insert", "rule", "inet", host.NftTable, chain,
		ifaceMatch, `"`+iface+`"`, "ip", addressMatch, ".", "tcp", "dport", "@"+set, "accept")
}

func firewallElement(peer netip.Addr, port uint16) string {
	return fmt.Sprintf("{ %s . %d }", peer, port)
}

func allowSource(iface string, source netip.Addr, port uint16) error {
	if err := ensureSet(nftSourceSet, "output", "oifname", iface, "daddr"); err != nil {
		return err
	}
	return nftRun("The volume transfer firewall rule could not be added.",
		"add", "element", "inet", host.NftTable, nftSourceSet, firewallElement(source, port))
}

func revokeSource(source netip.Addr, port uint16) {
	_, _ = nft("delete", "element", "inet", host.NftTable, nftSourceSet, firewallElement(source, port))
}

func allowPeer(iface string, peer netip.Addr, port uint16) error {
	if err := ensureSet(nftSet, "input", "iifname", iface, "saddr"); err != nil {
		return err
	}
	return nftRun("The volume transfer firewall rule could not be added.",
		"add", "element", "inet", host.NftTable, nftSet, firewallElement(peer, port))
}

func revokePeer(peer netip.Addr, port uint16) {
	_, _ = nft("delete", "element", "inet", host.NftTable, nftSet, firewallElement(peer, port))
}

func (u *unit) restoreVolumeFirewall() {
	type allow struct {
		iface   string
		address netip.Addr
		port    uint16
	}
	var serves []allow
	u.volumeServes.Lock()
	for _, serve := range u.volumeServes.m {
		if serve.root == "/" {
			serves = append(serves, allow{serve.iface, serve.peerIP, serve.port})
		}
	}
	u.volumeServes.Unlock()
	for _, serve := range serves {
		if err := allowPeer(serve.iface, serve.address, serve.port); err != nil {
			slog.Warn("could not restore a volume transfer firewall rule", "error", err, "port", serve.port)
		}
	}
	var receives []allow
	u.receives.Lock()
	for _, receive := range u.receives.m {
		if receive.host && receive.progress.state() == passRunning {
			receives = append(receives, allow{receive.iface, receive.source.address, receive.source.port})
		}
	}
	u.receives.Unlock()
	for _, receive := range receives {
		if err := allowSource(receive.iface, receive.address, receive.port); err != nil {
			slog.Warn("could not restore a volume transfer firewall rule", "error", err, "port", receive.port)
		}
	}
}

func (u *unit) volumeRuntimeDir() string { return filepath.Join(u.node.Root, volumeRuntimeDir) }

func killGroup(pid int) {
	_, _ = host.OutputWithTimeout(exec.Command("kill", "-s", "KILL", "--", fmt.Sprintf("-%d", pid)), 10*time.Second)
}

// removeVolumeTransferLeftovers removes what an earlier Sentinel process
// left behind: rsync daemons, their files and the firewall elements.
func (u *unit) removeVolumeTransferLeftovers() {
	directory := u.volumeRuntimeDir()
	if entries, err := os.ReadDir(directory); err == nil {
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			if text, err := os.ReadFile(filepath.Join(path, "pid")); err == nil {
				if pid, err := strconv.ParseUint(strings.TrimSpace(string(text)), 10, 32); err == nil {
					config := filepath.Join(path, "rsyncd.conf")
					cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
					if err == nil && strings.Contains(host.Lossy(cmdline), config) {
						killGroup(int(pid))
					}
				}
			}
			_ = os.RemoveAll(path)
		}
	}
	if u.host() {
		_, _ = nft("flush", "set", "inet", host.NftTable, nftSet)
		_, _ = nft("flush", "set", "inet", host.NftTable, nftSourceSet)
	}
}

// volumeServe is a running rsync daemon. Its worker goroutine owns the
// process and removes the daemon, its files and its firewall element when
// it stops.
type volumeServe struct {
	generation uint64
	root       string
	names      []string
	peerIP     netip.Addr
	secret     [32]byte
	iface      string
	address    netip.Addr
	port       uint16
	deadline   *atomic.Int64
	stop       chan struct{}
	stopped    chan struct{}
}

func validateVolumeServe(request *controlv1.VolumeServeRequest) error {
	if !validTransferID(request.GetTransferId()) {
		return errors.New("The transfer ID is invalid.")
	}
	if request.GetStop() {
		return nil
	}
	if err := volumes.ValidateNames(request.GetNames()); err != nil {
		return err
	}
	if _, ok := host.ParseIPv4(request.GetPeerIp()); !ok {
		return errors.New("The peer address is invalid.")
	}
	if !validSecret(request.GetSecret()) {
		return errors.New("The transfer secret is invalid.")
	}
	if request.GetExpiresAtUnixMs() <= host.NowMillis() {
		return errors.New("The transfer has expired.")
	}
	return nil
}

func (u *unit) volumeServingPorts() map[uint16]bool {
	u.volumeServes.Lock()
	defer u.volumeServes.Unlock()
	ports := make(map[uint16]bool, len(u.volumeServes.m))
	for _, serve := range u.volumeServes.m {
		ports[serve.port] = true
	}
	return ports
}

func (u *unit) stopVolumeServe(transferID string) {
	u.volumeServes.Lock()
	serve := u.volumeServes.m[transferID]
	delete(u.volumeServes.m, transferID)
	u.volumeServes.Unlock()
	if serve != nil {
		close(serve.stop)
		<-serve.stopped
	}
}

// storeMax raises value to at least candidate.
func storeMax(value *atomic.Int64, candidate int64) {
	for {
		current := value.Load()
		if current >= candidate || value.CompareAndSwap(current, candidate) {
			return
		}
	}
}

type namedPath struct{ name, path string }

func (u *unit) mountpoints(names []string) ([]namedPath, error) {
	paths := make([]namedPath, 0, len(names))
	for _, name := range names {
		path, err := volumes.Mountpoint(u.node.Podman, name)
		if err != nil {
			return nil, err
		}
		paths = append(paths, namedPath{name, path})
	}
	return paths, nil
}

func (u *unit) serveVolumes(request *controlv1.VolumeServeRequest) (*controlv1.VolumeServeResult, error) {
	if err := validateVolumeServe(request); err != nil {
		return nil, err
	}
	if request.GetStop() {
		u.stopVolumeServe(request.GetTransferId())
		_ = os.RemoveAll(filepath.Join(u.volumeRuntimeDir(), request.GetTransferId()))
		return &controlv1.VolumeServeResult{}, nil
	}
	peerIP, _ := host.ParseIPv4(request.GetPeerIp())
	names := slices.Sorted(slices.Values(request.GetNames()))
	secret := digest(request.GetSecret())

	var running *volumeServe
	u.volumeServes.Lock()
	if serve := u.volumeServes.m[request.GetTransferId()]; serve != nil {
		if !slices.Equal(serve.names, names) || serve.peerIP != peerIP || serve.secret != secret {
			u.volumeServes.Unlock()
			return nil, errors.New("The transfer ID is already used for other volumes.")
		}
		storeMax(serve.deadline, request.GetExpiresAtUnixMs())
		running = serve
	}
	u.volumeServes.Unlock()
	mountpoints, err := u.mountpoints(names)
	if err != nil {
		return nil, err
	}
	var address netip.Addr
	var port uint16
	if running != nil {
		address, port = running.address, running.port
	} else if address, port, err = u.startVolumeServe(request, peerIP, names, secret, mountpoints); err != nil {
		return nil, err
	}
	result := &controlv1.VolumeServeResult{Address: address.String(), Port: uint32(port)}
	for _, mount := range mountpoints {
		result.Volumes = append(result.Volumes, &controlv1.VolumeUsage{Name: mount.name, UsedBytes: usedBytes(mount.path)})
	}
	return result, nil
}

// daemon is a started rsync daemon. exited is closed when it ended.
type daemon struct {
	cmd    *exec.Cmd
	exited chan struct{}
}

func (d *daemon) kill() {
	killGroup(d.cmd.Process.Pid)
	<-d.exited
}

func (u *unit) startVolumeServe(request *controlv1.VolumeServeRequest, peerIP netip.Addr, names []string, secret [32]byte, mountpoints []namedPath) (netip.Addr, uint16, error) {
	if err := ensureRsync(); err != nil {
		return netip.Addr{}, 0, err
	}
	m, err := u.readMesh()
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if _, err := m.peerNode(request.GetPeerIp()); err != nil {
		return netip.Addr{}, 0, err
	}
	used := u.volumeServingPorts()
	for port := range u.imageServingPorts() {
		used[port] = true
	}
	directory := filepath.Join(u.volumeRuntimeDir(), request.GetTransferId())
	_ = os.RemoveAll(directory)
	if os.MkdirAll(directory, 0o700) != nil {
		return netip.Addr{}, 0, errors.New("The transfer directory could not be created.")
	}
	port, child, err := func() (uint16, *daemon, error) {
		if err := writePrivate(filepath.Join(directory, "secrets"), []byte(rsyncUser+":"+request.GetSecret()+"\n")); err != nil {
			return 0, nil, err
		}
		lastError := errors.New("No transfer port is free.")
		for port := host.TransferPortFirst; port <= host.TransferPortLast; port++ {
			if used[port] {
				continue
			}
			config := rsyncdConfig(directory, m.address, port, peerIP, mountpoints)
			if err := writePrivate(filepath.Join(directory, "rsyncd.conf"), []byte(config)); err != nil {
				return 0, nil, err
			}
			child, err := startDaemon(directory, m.address, port)
			if err == nil {
				return port, child, nil
			}
			if errors.Is(err, errPortInUse) {
				continue
			}
			lastError = err
			break
		}
		return 0, nil, lastError
	}()
	if err != nil {
		_ = os.RemoveAll(directory)
		return netip.Addr{}, 0, err
	}
	if u.host() {
		if err := allowPeer(m.iface, peerIP, port); err != nil {
			child.kill()
			_ = os.RemoveAll(directory)
			return netip.Addr{}, 0, err
		}
	}

	serve := &volumeServe{
		generation: u.generation.Add(1),
		root:       u.node.Root,
		names:      names,
		peerIP:     peerIP,
		secret:     secret,
		iface:      m.iface,
		address:    m.address,
		port:       port,
		deadline:   new(atomic.Int64),
		stop:       make(chan struct{}),
		stopped:    make(chan struct{}),
	}
	serve.deadline.Store(request.GetExpiresAtUnixMs())
	transferID := request.GetTransferId()
	go func() {
		defer close(serve.stopped)
		u.runVolumeServe(transferID, serve, child)
	}()
	u.volumeServes.Lock()
	u.volumeServes.m[transferID] = serve
	u.volumeServes.Unlock()
	return m.address, port, nil
}

func (u *unit) runVolumeServe(transferID string, serve *volumeServe, child *daemon) {
	for {
		remaining := serve.deadline.Load() - host.NowMillis()
		if remaining <= 0 {
			slog.Info("volume transfer expired", "transfer_id", transferID)
			break
		}
		timer := time.NewTimer(time.Duration(min(max(remaining, 1), 1_000)) * time.Millisecond)
		select {
		case <-serve.stop:
			timer.Stop()
		case <-child.exited:
			timer.Stop()
			slog.Warn("the volume transfer daemon exited", "transfer_id", transferID)
		case <-timer.C:
			continue
		}
		break
	}
	child.kill()
	if serve.root == "/" {
		revokePeer(serve.peerIP, serve.port)
	}
	u.volumeServes.Lock()
	defer u.volumeServes.Unlock()
	if current := u.volumeServes.m[transferID]; current != nil && current.generation == serve.generation {
		delete(u.volumeServes.m, transferID)
		_ = os.RemoveAll(filepath.Join(serve.root, volumeRuntimeDir, transferID))
	}
}

func writePrivate(path string, contents []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		_, err = file.Write(contents)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return errors.New("A transfer file could not be written.")
	}
	return nil
}

func rsyncdConfig(directory string, address netip.Addr, port uint16, peerIP netip.Addr, mountpoints []namedPath) string {
	var config strings.Builder
	fmt.Fprintf(&config, "address = %s\nport = %d\nuse chroot = yes\nread only = yes\nnumeric ids = yes\nuid = 0\ngid = 0\nreverse lookup = no\nlog file = %s\n",
		address, port, filepath.Join(directory, "rsyncd.log"))
	secrets := filepath.Join(directory, "secrets")
	for _, mount := range mountpoints {
		fmt.Fprintf(&config, "\n[%s]\npath = %s\nauth users = %s\nsecrets file = %s\nhosts allow = %s\nhosts deny = *\n",
			mount.name, mount.path, rsyncUser, secrets, peerIP)
	}
	return config.String()
}

var errPortInUse = errors.New("the port is in use")

// listening reads /proc/net/tcp, which prints an IPv4 address as the hex of
// its bytes read as a little-endian number, and the port in hex.
func listening(address netip.Addr, port uint16) bool {
	octets := address.As4()
	local := fmt.Sprintf("%08X:%04X", uint32(octets[0])|uint32(octets[1])<<8|uint32(octets[2])<<16|uint32(octets[3])<<24, port)
	table, err := os.ReadFile("/proc/net/tcp")
	if err != nil || !utf8.Valid(table) {
		return false
	}
	lines := strings.Split(string(table), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) > 3 && fields[1] == local && fields[3] == "0A" {
			return true
		}
	}
	return false
}

func startDaemon(directory string, address netip.Addr, port uint16) (*daemon, error) {
	logPath := filepath.Join(directory, "rsyncd.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, errors.New("The transfer log could not be opened.")
	}
	cmd := exec.Command("rsync", "--daemon", "--no-detach", "--config="+filepath.Join(directory, "rsyncd.conf"))
	cmd.Stderr = log
	// Its own process group, so a stop also ends the per-connection children.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err = cmd.Start()
	log.Close()
	if err != nil {
		if notFound(err) {
			return nil, errors.New("rsync is not installed on this Node.")
		}
		return nil, errors.New("The rsync daemon could not be started.")
	}
	child := &daemon{cmd: cmd, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(child.exited)
	}()
	_ = os.WriteFile(filepath.Join(directory, "pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o666)
	started := time.Now()
	for time.Since(started) < daemonStartTimeout {
		select {
		case <-child.exited:
			text, _ := os.ReadFile(logPath)
			_ = os.Remove(logPath)
			if strings.Contains(host.Lossy(text), "Address already in use") {
				return nil, errPortInUse
			}
			return nil, errors.New(tail(host.Lossy(text), "The rsync daemon exited."))
		default:
		}
		if listening(address, port) {
			return child, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	child.kill()
	return nil, errors.New("The rsync daemon did not start in time.")
}

// tail is the end of text (at most errorMaxChars characters) without
// surrounding white space, or fallback when it is empty.
func tail(text, fallback string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return fallback
	}
	runes := []rune(text)
	return string(runes[max(len(runes)-errorMaxChars, 0):])
}

// usedBytes is the apparent size of the files under path, like `du -sb`: a
// hard-linked file counts once, and symbolic links are not followed.
func usedBytes(path string) uint64 {
	type inode struct{ dev, ino uint64 }
	var total uint64
	seen := make(map[inode]bool)
	pending := []string{path}
	for len(pending) > 0 {
		directory := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		entries, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if info.IsDir() {
				pending = append(pending, filepath.Join(directory, entry.Name()))
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink > 1 && !info.IsDir() {
				key := inode{uint64(stat.Dev), stat.Ino}
				if seen[key] {
					continue
				}
				seen[key] = true
			}
			total = saturatingAdd(total, uint64(info.Size()))
		}
	}
	return total
}

type passState int

const (
	passRunning passState = iota
	passSucceeded
	passFailed
)

func (s passState) String() string {
	switch s {
	case passRunning:
		return "running"
	case passSucceeded:
		return "succeeded"
	default:
		return "failed"
	}
}

type receiveProgress struct {
	mu         sync.Mutex
	pass       passState
	bytesTotal uint64
	bytesDone  uint64
	err        string
	finishedAt time.Time
	// A failure was returned to Coolify; the next request starts the pass
	// again.
	failureReported bool
}

func (p *receiveProgress) state() passState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pass
}

func (p *receiveProgress) finished() (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.finishedAt, !p.finishedAt.IsZero()
}

func (p *receiveProgress) finish(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		p.pass = passSucceeded
		p.bytesTotal = max(p.bytesTotal, p.bytesDone)
	} else {
		p.pass = passFailed
		p.err = err.Error()
	}
	p.finishedAt = time.Now()
}

func (p *receiveProgress) snapshot() *controlv1.VolumeReceiveResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pass == passFailed {
		p.failureReported = true
	}
	return &controlv1.VolumeReceiveResult{
		State:      p.pass.String(),
		BytesTotal: p.bytesTotal,
		BytesDone:  p.bytesDone,
		Error:      p.err,
	}
}

type endpoint struct {
	address netip.Addr
	port    uint16
}

type receiveKey struct{ transferID, pass string }

type receive struct {
	source endpoint
	// iface is the WireGuard interface of the output allow.
	iface string
	// host: runs on the host, so the output allow is in the host firewall.
	host     bool
	names    []string
	secret   [32]byte
	progress *receiveProgress
}

func validateReceive(request *controlv1.VolumeReceiveRequest) error {
	if !validTransferID(request.GetTransferId()) {
		return errors.New("The transfer ID is invalid.")
	}
	switch request.GetPass() {
	case "warm", "final", "verify":
	default:
		return errors.New("The transfer pass is invalid.")
	}
	if _, ok := host.ParseIPv4(request.GetSourceAddress()); !ok {
		return errors.New("The source address is invalid.")
	}
	if !transferPort(request.GetSourcePort()) {
		return errors.New("The source port is invalid.")
	}
	if !validSecret(request.GetSecret()) {
		return errors.New("The transfer secret is invalid.")
	}
	return volumes.ValidateNames(request.GetNames())
}

// pruneFinished drops the entries that finished more than retention ago,
// then the oldest finished ones above limit.
func pruneFinished[K comparable, V any](entries map[K]V, finished func(V) (time.Time, bool), retention time.Duration, limit int) {
	for key, entry := range entries {
		if at, ok := finished(entry); ok && time.Since(at) >= retention {
			delete(entries, key)
		}
	}
	for len(entries) > limit {
		var oldestKey K
		var oldest time.Time
		found := false
		for key, entry := range entries {
			if at, ok := finished(entry); ok && (!found || at.Before(oldest)) {
				oldestKey, oldest, found = key, at, true
			}
		}
		if !found {
			return
		}
		delete(entries, oldestKey)
	}
}

func (u *unit) receive(request *controlv1.VolumeReceiveRequest) (*controlv1.VolumeReceiveResult, error) {
	if err := validateReceive(request); err != nil {
		return nil, err
	}
	sourceAddress, _ := host.ParseIPv4(request.GetSourceAddress())
	source := endpoint{sourceAddress, uint16(request.GetSourcePort())}
	names := slices.Sorted(slices.Values(request.GetNames()))
	secret := digest(request.GetSecret())
	key := receiveKey{request.GetTransferId(), request.GetPass()}

	u.receives.Lock()
	locked := true
	defer func() {
		if locked {
			u.receives.Unlock()
		}
	}()
	pruneFinished(u.receives.m, func(r *receive) (time.Time, bool) { return r.progress.finished() }, receiveRetention, receiveMaxEntries)
	if existing := u.receives.m[key]; existing != nil {
		if existing.source != source || !slices.Equal(existing.names, names) || existing.secret != secret {
			return nil, errors.New("The transfer ID is already used for other volumes.")
		}
		existing.progress.mu.Lock()
		restart := existing.progress.pass == passFailed && existing.progress.failureReported
		existing.progress.mu.Unlock()
		if !restart {
			return existing.progress.snapshot(), nil
		}
	}
	for other, receive := range u.receives.m {
		if other.transferID == key.transferID && other.pass != key.pass && receive.progress.state() == passRunning {
			return nil, errors.New("Another pass of this transfer is still running.")
		}
	}
	if err := ensureRsync(); err != nil {
		return nil, err
	}
	m, err := u.readMesh()
	if err != nil {
		return nil, err
	}
	if _, err := m.peerNode(request.GetSourceAddress()); err != nil {
		return nil, err
	}
	onHost := u.host()
	if err := volumes.EnsureVolumes(u.node.Podman, names); err != nil {
		return nil, err
	}
	mountpoints, err := u.mountpoints(names)
	if err != nil {
		return nil, err
	}
	progress := &receiveProgress{pass: passRunning}
	u.receives.m[key] = &receive{source: source, iface: m.iface, host: onHost, names: names, secret: secret, progress: progress}
	u.receives.Unlock()
	locked = false

	if onHost {
		if err := allowSource(m.iface, source.address, source.port); err != nil {
			progress.mu.Lock()
			progress.pass = passFailed
			progress.err = err.Error()
			progress.finishedAt = time.Now()
			progress.mu.Unlock()
			return nil, err
		}
	}
	warm := request.GetPass() == "warm"
	verify := request.GetPass() == "verify"
	password := request.GetSecret()
	transferID := request.GetTransferId()
	go func() {
		var outcome error
		if verify {
			outcome = verifyVolumes(source, password, mountpoints)
		} else {
			outcome = copyVolumes(source, password, mountpoints, warm, progress)
		}
		if onHost {
			revokeSource(source.address, source.port)
		}
		if outcome != nil {
			slog.Warn("a volume transfer pass failed", "transfer_id", transferID, "error", outcome)
		}
		progress.finish(outcome)
	}()
	return progress.snapshot(), nil
}

func rsyncCommand(source endpoint, password, name, path string, flags ...string) *exec.Cmd {
	arguments := append(flags,
		fmt.Sprintf("rsync://%s@%s:%d/%s/", rsyncUser, source.address, source.port, name),
		path+"/")
	cmd := exec.Command("rsync", arguments...)
	pathVariable, ok := os.LookupEnv("PATH")
	if !ok {
		pathVariable = defaultPath
	}
	cmd.Env = []string{"PATH=" + pathVariable, "LC_ALL=C", "RSYNC_PASSWORD=" + password}
	return cmd
}

// verifyVolumes compares every file of each volume with the source by
// checksum, without changing anything. It fails when rsync would copy,
// change, or delete any file, so a move switches only to an exact copy.
func verifyVolumes(source endpoint, password string, mountpoints []namedPath) error {
	for _, mount := range mountpoints {
		output, err := host.OutputWithTimeout(rsyncCommand(source, password, mount.name, mount.path,
			"-aHAX", "--numeric-ids", "--checksum", "--dry-run", "--delete", "--itemize-changes",
			"--no-inc-recursive", "--contimeout=30", "--timeout=600"), verifyTimeout)
		if err != nil {
			return fmt.Errorf("The check of the volume %s did not finish.", mount.name)
		}
		if !output.Success {
			return errors.New(tail(host.Lossy(output.Stderr), fmt.Sprintf("rsync could not check the volume %s.", mount.name)))
		}
		var differences []string
		for _, line := range rustLines(host.Lossy(output.Stdout)) {
			if strings.TrimSpace(line) != "" {
				differences = append(differences, line)
			}
		}
		if len(differences) > 0 {
			message := fmt.Sprintf("The copy of the volume %s differs from the source in %d entries, for example: %s",
				mount.name, len(differences), strings.Join(differences[:min(len(differences), 5)], "; "))
			return errors.New(host.TruncateChars(message, errorMaxChars))
		}
	}
	return nil
}

// rustLines splits text like Rust's str::lines: at "\n", without a final
// empty line, and without a "\r" before the "\n".
func rustLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

// copyVolumes copies the volumes one after another. bytesDone and
// bytesTotal add up all volumes; the total of the volume being copied is
// estimated from the rsync percentage, so it grows while the pass runs.
func copyVolumes(source endpoint, password string, mountpoints []namedPath, warm bool, progress *receiveProgress) error {
	var finished uint64
	for _, mount := range mountpoints {
		cmd := rsyncCommand(source, password, mount.name, mount.path,
			"-aHAX", "--numeric-ids", "--sparse", "--delete", "--info=progress2",
			"--no-inc-recursive", "--contimeout=30", "--timeout=600")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			if notFound(err) {
				return errors.New("rsync is not installed on this Node.")
			}
			return errors.New("rsync could not be started.")
		}
		var volumeDone uint64
		buffer := make([]byte, 4096)
		line := make([]byte, 0, 512)
		for {
			read, err := stdout.Read(buffer)
			for _, b := range buffer[:read] {
				if b != '\r' && b != '\n' {
					if len(line) < 512 {
						line = append(line, b)
					}
					continue
				}
				if done, percent, ok := parseProgress(host.Lossy(line)); ok {
					volumeDone = done
					var volumeTotal uint64
					if percent != 0 {
						volumeTotal = saturatingMul(done, 100) / percent
					}
					progress.mu.Lock()
					progress.bytesDone = saturatingAdd(finished, done)
					progress.bytesTotal = saturatingAdd(finished, max(volumeTotal, done))
					progress.mu.Unlock()
				}
				line = line[:0]
			}
			if err != nil || read == 0 {
				break
			}
		}
		err = cmd.Wait()
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			return errors.New("rsync did not finish.")
		}
		// 24: source files vanished while the source still ran; the final
		// pass copies them.
		if state := cmd.ProcessState; !state.Success() && !(warm && state.ExitCode() == 24) {
			return errors.New(tail(host.Lossy(stderr.Bytes()), fmt.Sprintf("rsync failed for the volume %s.", mount.name)))
		}
		finished = saturatingAdd(finished, volumeDone)
		progress.mu.Lock()
		progress.bytesDone = finished
		progress.bytesTotal = finished
		progress.mu.Unlock()
	}
	return nil
}

// parseProgress parses an `--info=progress2` line such as
// `  1,234,567  45%   10.00MB/s    0:00:10 (xfr#1, to-chk=0/3)`.
func parseProgress(line string) (done, percent uint64, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, 0, false
	}
	if done, ok = parseU64(strings.ReplaceAll(fields[0], ",", "")); !ok {
		return 0, 0, false
	}
	value, cut := strings.CutSuffix(fields[1], "%")
	if !cut {
		return 0, 0, false
	}
	if percent, ok = parseU64(value); !ok {
		return 0, 0, false
	}
	return done, percent, true
}
