// Package ingress is the thin HTTP ingress: Caddy on ports 80 and 443 of
// every ingress Node, with the cluster-wide route table in Corrosion, its
// certificates sealed with the cluster TLS key, and the ACME issuer that
// orders them.
//
// Coolify writes routes (host to workload and port) and internal names (DNS
// label to workload) through ingress.reconcile.v1, sent to every Node. Every
// ingress Node renders its own Caddy configuration from its local Corrosion:
// the routes plus the live workload endpoints that the Sentinels publish. A
// Node therefore keeps routing, and follows workload moves, while Coolify is
// unavailable.
package ingress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// RenderInterval is the longest wait between two renders.
const RenderInterval = 5 * time.Second

// Ingress is the ingress of one Node root. Its lock serializes the renderer
// with the ingress command and cluster leave, so a render cannot re-create
// the configuration after ingress was removed.
type Ingress struct {
	root string
	mu   sync.Mutex
}

func newIngress(root string) *Ingress { return &Ingress{root: root} }

// Lock holds the ingress lock until unlock.
func (i *Ingress) Lock() (unlock func()) {
	i.mu.Lock()
	return i.mu.Unlock
}

// Enabled reports whether ingress is enabled on this Node.
func (i *Ingress) Enabled() bool { return enabled(i.root) }

// Unit is the current text of the ingress systemd unit.
func (i *Ingress) Unit() string { return UnitText() }

// Remove stops and removes the ingress. The caller holds Lock.
func (i *Ingress) Remove() error { return remove(i.root) }

func stateFile(root string) string { return host.StatePath(root, stateFileName) }

func enabled(root string) bool {
	_, err := os.Stat(stateFile(root))
	return err == nil
}

func isHostRoot(root string) bool { return filepath.Clean(root) == "/" }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// reconcile applies ingress.reconcile.v1.
func (i *Ingress) reconcile(request *controlv1.IngressReconcileRequest) (*controlv1.IngressReconcileResult, error) {
	if err := validateRequest(request); err != nil {
		return nil, err
	}
	defer i.Lock()()
	root := i.root
	identity, err := corrosion.ReadIdentity(root)
	if err != nil {
		return nil, err
	}
	if request.GetEnabled() && identity == nil {
		return nil, errors.New("This Node is not in a cluster, so it cannot serve ingress.")
	}
	onHost := isHostRoot(root)
	// Every cluster Node writes the tables, so names resolve without an
	// ingress Node.
	if identity != nil && request.GetRevision() > 0 {
		if _, err := corrosion.EnsureSchema(root); err != nil {
			return nil, err
		}
		if onHost {
			stored, err := readStoredRoutes(identity.OwnerNodeIP)
			if err != nil {
				return nil, err
			}
			transaction, err := planRouteWrite(stored, request, host.UnixSeconds())
			if err != nil {
				return nil, err
			}
			if transaction != nil {
				if err := corrosion.PostTransaction(identity.OwnerNodeIP, transaction); err != nil {
					return nil, err
				}
			}
		}
	}
	result := &controlv1.IngressReconcileResult{
		Revision:   request.GetRevision(),
		RouteCount: uint64(len(request.GetRoutes())),
		NameCount:  uint64(len(request.GetNames())),
	}
	if !request.GetEnabled() {
		if err := remove(root); err != nil {
			return nil, err
		}
		result.CaddyVersion = request.GetCaddyVersion()
		return result, nil
	}

	binaryChanged := false
	if onHost {
		if binaryChanged, err = installCaddy(); err != nil {
			return nil, err
		}
		if err := ensureIngressUser(); err != nil {
			return nil, err
		}
	}
	unitChanged, err := host.WriteIfChanged(filepath.Join(root, host.IngressUnitFile), []byte(UnitText()), 0o644)
	if err != nil {
		return nil, err
	}
	if err := ensureConfigDir(root); err != nil {
		return nil, err
	}
	if configPath := filepath.Join(root, configFile); !exists(configPath) {
		if err := host.AtomicWrite(configPath, bootstrapConfig(), 0o644); err != nil {
			return nil, err
		}
	}
	if onHost {
		if unitChanged {
			if err := host.Run(exec.Command("systemctl", "daemon-reload"), "Systemd could not reload the ingress unit."); err != nil {
				return nil, err
			}
		}
		if err := host.Run(exec.Command("systemctl", "enable", "--now", host.IngressUnit), "The Coolify ingress could not start."); err != nil {
			return nil, err
		}
		if unitChanged || binaryChanged {
			if err := host.Run(exec.Command("systemctl", "restart", host.IngressUnit), "The Coolify ingress could not restart."); err != nil {
				return nil, err
			}
		}
		if err := waitUntilCaddyAnswers(); err != nil {
			return nil, err
		}
	}
	if err := applyTLS(root, request); err != nil {
		return nil, err
	}
	if err := applyTrustedForwards(root, request); err != nil {
		return nil, err
	}
	if err := host.AtomicWrite(stateFile(root), []byte("enabled "+CaddyVersion+"\n"), 0o600); err != nil {
		return nil, err
	}
	result.Enabled = true
	result.CaddyVersion = CaddyVersion
	result.Active = onHost
	result.TlsEnabled = request.GetTlsEnabled()
	return result, nil
}

// remove stops and removes the ingress unit, configuration and state.
// Corrosion routes stay: other Nodes still serve them. The caller holds the
// ingress lock.
func remove(root string) error {
	onHost := isHostRoot(root)
	if onHost {
		_ = exec.Command("systemctl", "disable", "--now", host.IngressUnit).Run()
	}
	config := filepath.Join(root, configFile)
	for _, path := range []string{filepath.Join(root, host.IngressUnitFile), config, config + ".tmp", stateFile(root)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.New("A managed ingress file could not be removed.")
		}
	}
	_ = removeEmptyDir(filepath.Join(root, configDir))
	if err := removeTLS(root); err != nil {
		return err
	}
	if err := removeTrustedForwards(root); err != nil {
		return err
	}
	if onHost {
		if err := host.Run(exec.Command("systemctl", "daemon-reload"), "Systemd could not reload after the ingress was removed."); err != nil {
			return err
		}
		_ = exec.Command("systemctl", "reset-failed", host.IngressUnit).Run()
	}
	return nil
}

// removeEmptyDir removes path only when it is an empty directory, like
// fs::remove_dir.
func removeEmptyDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return err
	}
	return os.Remove(path)
}

// installCaddy installs the pinned Caddy release after verifying its
// pinned SHA-512. It reports whether the binary changed.
func installCaddy() (bool, error) {
	if installed, err := os.ReadFile(caddyVersionFile); err == nil &&
		strings.TrimSpace(string(installed)) == CaddyVersion && exists(caddyBinary) {
		return false, nil
	}
	architecture, err := exec.Command("uname", "-m").Output()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return false, errors.New("The host architecture could not be detected.")
		}
	}
	url, checksum, err := caddyDownload(host.Lossy(architecture))
	if err != nil {
		return false, err
	}
	directory := fmt.Sprintf("/var/lib/coolify/downloads/caddy-%d", os.Getpid())
	_ = os.RemoveAll(directory)
	if err := os.MkdirAll(directory, 0o777); err != nil {
		return false, errors.New("The Caddy download directory could not be created.")
	}
	defer os.RemoveAll(directory)
	archive := filepath.Join(directory, "caddy.tar.gz")
	if err := host.Run(exec.Command("curl", "-fsSL", "--retry", "3", "--max-time", "120", "-o", archive, url), "Caddy could not be downloaded."); err != nil {
		return false, err
	}
	sum, err := host.Sha512File(archive)
	if err != nil {
		return false, err
	}
	if sum != checksum {
		return false, errors.New("The Caddy download does not match its pinned SHA-512 checksum.")
	}
	if err := host.Run(exec.Command("tar", "-xzf", archive, "-C", directory, "caddy"), "Caddy could not be extracted."); err != nil {
		return false, err
	}
	if err := host.Run(exec.Command("install", "-m", "0755", filepath.Join(directory, "caddy"), caddyBinary), "Caddy could not be installed."); err != nil {
		return false, err
	}
	if err := host.AtomicWrite(caddyVersionFile, []byte(CaddyVersion+"\n"), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// EnsureUID creates the Caddy service user when it is missing, and returns
// its uid.
func EnsureUID() (uint32, error) {
	if err := ensureIngressUser(); err != nil {
		return 0, err
	}
	uid, _, err := ingressOwner()
	return uint32(uid), err
}

func ensureIngressUser() error {
	if exec.Command("id", "-u", ingressUser).Run() == nil {
		return nil
	}
	return host.Run(
		exec.Command("useradd", "--system", "--home", ingressHome, "--no-create-home", "--shell", "/usr/sbin/nologin", ingressUser),
		"The Coolify ingress service user could not be created.",
	)
}

// caddyAnswers reports whether Caddy runs and answers on its admin socket.
// `systemctl is-active` alone also reports a crash-looping unit as active
// between restarts.
func caddyAnswers() bool {
	return exec.Command("curl", "--fail", "--silent", "--output", "/dev/null", "--max-time", "2",
		"--unix-socket", adminSocket, "http://localhost/config/").Run() == nil
}

// waitUntilCaddyAnswers waits up to ten seconds for Caddy to answer, so a
// unit that cannot start fails the command instead of being reported as
// active.
func waitUntilCaddyAnswers() error {
	for range 20 {
		if caddyAnswers() {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("The Coolify ingress did not start. Check `journalctl -u %s` on the Node.", host.IngressUnit)
}

// ensureConfigDir creates the configuration directory readable by the Caddy
// service user.
func ensureConfigDir(root string) error {
	directory := filepath.Join(root, configDir)
	if os.MkdirAll(directory, 0o777) != nil || os.Chmod(directory, 0o755) != nil {
		return errors.New("The ingress configuration directory could not be created.")
	}
	return nil
}

// renderOutcome is what a render did. A non-empty skipped is the reason the
// render did not run.
type renderOutcome struct {
	skipped string
	written bool
	// loaded tells whether Caddy runs the configuration.
	loaded bool
}

// renderState is the renderer memory between passes: the hash of the
// configuration Caddy last accepted from this Sentinel.
type renderState struct {
	loaded string
}

// loadFunc loads a configuration into Caddy. running is false when Caddy is
// not running; systemd starts it with the file.
type loadFunc func(config []byte) (running bool, err error)

// applyConfig writes config only when it changed, and loads it into Caddy
// until Caddy accepted it once. A failed load keeps the file and is retried
// next pass.
func applyConfig(root string, config []byte, state *renderState, load loadFunc) (renderOutcome, error) {
	written, err := host.WriteIfChanged(filepath.Join(root, configFile), config, 0o644)
	if err != nil {
		return renderOutcome{}, err
	}
	digest := host.Hash(config)
	if !written && state.loaded == digest {
		return renderOutcome{written: written, loaded: true}, nil
	}
	state.loaded = ""
	running, err := load(config)
	if err != nil {
		return renderOutcome{}, err
	}
	if running {
		state.loaded = digest
	}
	return renderOutcome{written: written, loaded: running}, nil
}

// loadIntoCaddy loads a configuration through Caddy's admin socket.
func loadIntoCaddy(config []byte) (bool, error) {
	if !exists(adminSocket) {
		return false, nil
	}
	cmd := exec.Command("curl", "--fail-with-body", "--silent", "--show-error", "--unix-socket", adminSocket,
		"--max-time", "30", "--header", "Content-Type: application/json", "--data-binary", "@-", "http://localhost/load")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return false, errors.New("curl is unavailable.")
	}
	if err := cmd.Start(); err != nil {
		return false, errors.New("curl is unavailable.")
	}
	_, written := stdin.Write(config)
	stdin.Close()
	err = cmd.Wait()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return false, errors.New("Caddy could not load the ingress configuration.")
	}
	if cmd.ProcessState.Success() {
		if written != nil {
			return false, errors.New("The ingress configuration could not be sent.")
		}
		return true, nil
	}
	// curl exit 7: the socket refused the connection, so Caddy is stopping.
	if cmd.ProcessState.ExitCode() == 7 {
		return false, nil
	}
	var parts []string
	for _, part := range [][]byte{stdout.Bytes(), stderr.Bytes()} {
		if text := host.TrimmedLossy(part); text != "" {
			parts = append(parts, text)
		}
	}
	if message := host.TruncateChars(strings.Join(parts, " "), 500); message != "" {
		return false, errors.New("Caddy could not load the ingress configuration: " + message)
	}
	return false, errors.New("Caddy could not load the ingress configuration.")
}

// renderOnce renders the Caddy configuration from the local Corrosion. A
// Corrosion read error keeps the last configuration; it never renders an
// empty one.
func (i *Ingress) renderOnce(state *renderState, load loadFunc) (renderOutcome, error) {
	defer i.Lock()()
	root := i.root
	if !enabled(root) {
		state.loaded = ""
		return renderOutcome{skipped: "ingress is not enabled on this Node"}, nil
	}
	identity, err := corrosion.ReadIdentity(root)
	if err != nil {
		return renderOutcome{}, err
	}
	if identity == nil {
		return renderOutcome{skipped: "this Node is not in a cluster"}, nil
	}
	if !isHostRoot(root) {
		return renderOutcome{skipped: "ingress rendering only runs against the host root"}, nil
	}
	owner := identity.OwnerNodeIP
	routes, err := readStoredRoutes(owner)
	if err != nil {
		return renderOutcome{}, err
	}
	rows, err := corrosion.Query(owner, endpointsQuerySQL)
	if err != nil {
		return renderOutcome{}, err
	}
	endpoints := parseLiveEndpoints(rows)
	var challenges []challenge
	var certificates []loadedCertificate
	if keys := readKeys(root); len(keys) > 0 {
		rows, err := corrosion.Query(owner, challengesQuerySQL)
		if err != nil {
			return renderOutcome{}, err
		}
		challenges = parseChallenges(rows)
		rows, err = corrosion.Query(owner, certificatesQuerySQL)
		if err != nil {
			return renderOutcome{}, err
		}
		stored := parseCertificates(rows)
		hosts := map[string]bool{}
		for _, route := range routes.routes {
			if !route.httpOnly {
				hosts[route.host] = true
			}
		}
		if certificates, err = writeCertificates(root, keys, stored, hosts, host.UnixSeconds()); err != nil {
			return renderOutcome{}, err
		}
	}
	config := renderCaddyConfigTrusting(routes.routes, endpoints, owner, challenges, certificates, readTrustedForwards(root))
	outcome, err := applyConfig(root, config, state, load)
	if err != nil {
		return renderOutcome{}, err
	}
	if err := removeStale(root, certificates); err != nil {
		return renderOutcome{}, err
	}
	return outcome, nil
}

// RenderOnce renders once with no memory of earlier loads, so Caddy loads
// the result. A drain uses it to drop an endpoint without waiting for the
// renderer.
func (i *Ingress) RenderOnce() error {
	_, err := i.renderOnce(&renderState{}, loadIntoCaddy)
	return err
}

// runRenderer renders whenever trigger fires and every RenderInterval,
// until ctx ends.
func (i *Ingress) runRenderer(ctx context.Context, trigger <-chan struct{}) {
	ticker := time.NewTicker(RenderInterval)
	defer ticker.Stop()
	var state renderState
	lastError := ""
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-trigger:
			}
		}
		if ctx.Err() != nil {
			return
		}
		outcome, err := i.renderOnce(&state, loadIntoCaddy)
		switch {
		case err != nil:
			if lastError == err.Error() {
				slog.Debug("ingress rendering still failing", "error", err)
			} else {
				slog.Warn("could not render the ingress configuration; the last configuration stays active", "error", err)
			}
			lastError = err.Error()
		case outcome.skipped != "":
			lastError = ""
		default:
			if lastError != "" {
				slog.Info("ingress rendering recovered")
				lastError = ""
			}
			if outcome.written {
				slog.Info("rendered a new ingress configuration", "loaded", outcome.loaded)
			}
		}
	}
}
