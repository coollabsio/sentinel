package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestTransferCommandsAreJournaledLikeRust(t *testing.T) {
	node := controltest.NewNode(t)
	features := New(node)
	if node.Ports.RestoreTransferFirewall == nil {
		t.Fatal("the firewall port is not filled")
	}
	var types []string
	for _, handler := range features.Handlers {
		types = append(types, handler.Type)
		if handler.Journaled != (handler.Type == protocol.CapabilityVolumeDelete) || handler.ReadOnly || handler.NamesRefusal {
			t.Errorf("%s: journaled %v, read-only %v", handler.Type, handler.Journaled, handler.ReadOnly)
		}
	}
	want := "volume.delete.v1 volume.serve.v1 volume.receive.v1 volume.backup.v1 volume.restore.v1 volume.import.v1 database.dump.v1 database.restore.v1 database.import.v1 database.import.host_file.v1 image.serve.v1 image.fetch.v1"
	if got := strings.Join(types, " "); got != want {
		t.Fatalf("handlers %s", got)
	}
}

// fakeS3 keeps the uploaded parts and serves them as one object.
type fakeS3 struct {
	mu    sync.Mutex
	parts map[string][]byte
}

func (s *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		s.parts[r.URL.Path] = body
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%s"`, strings.TrimPrefix(r.URL.Path, "/")))
	case http.MethodGet:
		w.Write(s.parts["/part1"])
	}
}

func runCommand(t *testing.T, executor *control.Executor, id, commandType string, set func(*controlv1.Command)) *controlv1.CommandResult {
	t.Helper()
	cmd := controltest.Command(id, commandType)
	set(cmd)
	execution := executor.Execute(cmd, true)
	if !execution.Accepted {
		t.Fatalf("%s was refused: %v", id, execution.Result)
	}
	if failure := controltest.Error(execution.Result); failure != nil {
		t.Fatalf("%s failed: %s %s", id, failure.GetCode(), failure.GetMessage())
	}
	return execution.Result
}

func TestBacksUpAVolumeToS3AndRestoresItIntoAnotherVolume(t *testing.T) {
	for _, program := range []string{"tar", "zstd"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("%s is not installed", program)
		}
	}
	root := t.TempDir()
	source, target := filepath.Join(root, "source/_data"), filepath.Join(root, "target/_data")
	for _, dir := range []string{filepath.Join(source, "sub"), target} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(source, "sub/file"), []byte("volume data"), 0o640); err != nil {
		t.Fatal(err)
	}
	podman := filepath.Join(root, "podman")
	script := fmt.Sprintf(`#!/bin/sh
case "$*" in
"volume inspect --format {{.Mountpoint}} coolify-vol-source") echo %s;;
"volume inspect --format {{.Mountpoint}} coolify-vol-target") echo %s;;
esac
exit 0
`, source, target)
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s3 := &fakeS3{parts: make(map[string][]byte)}
	server := httptest.NewServer(s3)
	defer server.Close()

	node := controltest.NewNode(t)
	node.Podman = podman
	executor := controltest.NewExecutor(t, node, New(node).Handlers...)

	backup := func(id string) *controlv1.VolumeBackupResult {
		return runCommand(t, executor, id, protocol.CapabilityVolumeBackup, func(cmd *controlv1.Command) {
			cmd.Payload = &controlv1.Command_VolumeBackup{VolumeBackup: &controlv1.VolumeBackupRequest{
				BackupId:   "backup-1",
				VolumeName: "coolify-vol-source",
				PartUrls:   []*controlv1.VolumeBackupPartUrl{{PartNumber: 1, Url: server.URL + "/part1"}},
			}}
		}).GetVolumeBackup()
	}
	backedUp := backup("poll-0")
	if backedUp.GetState() != "running" {
		t.Fatalf("first poll %v", backedUp)
	}
	for i := 1; backedUp.GetState() == "running" && i < 100; i++ {
		time.Sleep(50 * time.Millisecond)
		backedUp = backup(fmt.Sprintf("poll-%d", i))
	}
	archive := s3.parts["/part1"]
	sum := sha256.Sum256(archive)
	if backedUp.GetState() != "succeeded" || backedUp.GetSha256() != hex.EncodeToString(sum[:]) ||
		backedUp.GetArchiveBytes() != uint64(len(archive)) || len(backedUp.GetParts()) != 1 ||
		backedUp.GetParts()[0].GetEtag() != `"etag-part1"` || backedUp.GetPartSizeBytes() != partSizeMin ||
		backedUp.GetNextPartNumber() != 0 {
		t.Fatalf("backup %v", backedUp)
	}
	if !bytes.HasPrefix(archive, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		t.Fatal("the archive is not zstd")
	}

	restore := func(id string) *controlv1.VolumeRestoreResult {
		return runCommand(t, executor, id, protocol.CapabilityVolumeRestore, func(cmd *controlv1.Command) {
			cmd.Payload = &controlv1.Command_VolumeRestore{VolumeRestore: &controlv1.VolumeRestoreRequest{
				RestoreId:    "restore-1",
				Step:         "download",
				VolumeName:   "coolify-vol-target",
				Url:          server.URL + "/object",
				Sha256:       backedUp.GetSha256(),
				ArchiveBytes: backedUp.GetArchiveBytes(),
			}}
		}).GetVolumeRestore()
	}
	restored := restore("restore-poll-0")
	for i := 1; restored.GetState() == "running" && i < 100; i++ {
		time.Sleep(50 * time.Millisecond)
		restored = restore(fmt.Sprintf("restore-poll-%d", i))
	}
	if restored.GetState() != "succeeded" || restored.GetBytesDone() != uint64(len(archive)) {
		t.Fatalf("restore %v", restored)
	}
	data, err := os.ReadFile(filepath.Join(target, "sub/file"))
	if err != nil || string(data) != "volume data" {
		t.Fatalf("restored %q, %v", data, err)
	}
	if info, _ := os.Stat(filepath.Join(target, "sub/file")); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}
}

func TestSwitchesTheRestoredDataIntoTheTargetVolume(t *testing.T) {
	root := t.TempDir()
	source, target := filepath.Join(root, "restored/_data"), filepath.Join(root, "live/_data")
	for dir, file := range map[string]string{source: "new", target: "old"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	podman := filepath.Join(root, "podman")
	script := fmt.Sprintf(`#!/bin/sh
case "$*" in
"volume inspect --format {{.Mountpoint}} coolify-vol-restored") echo %s;;
"volume inspect --format {{.Mountpoint}} coolify-vol-live") echo %s;;
esac
exit 0
`, source, target)
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	request := &controlv1.VolumeRestoreRequest{RestoreId: "r1", Step: "switch", VolumeName: "coolify-vol-restored", TargetVolumeName: "coolify-vol-live"}
	// A second switch after a finished one changes nothing.
	for range 2 {
		if err := switchVolumes(podman, request); err != nil {
			t.Fatal(err)
		}
		if !exists(filepath.Join(target, "new")) || !exists(filepath.Join(source, "old")) || !exists(filepath.Join(root, "live/restored-r1")) {
			t.Fatal("the volumes were not switched")
		}
	}
}

func TestFirewallCommandsMatchRust(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do printf '%%s|' \"$a\" >> %s; done\necho >> %s\n", log, log)
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	peer, source := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	if err := allowPeer("wg0", peer, 7800); err != nil {
		t.Fatal(err)
	}
	if err := allowSource("wg0", source, 7801); err != nil {
		t.Fatal(err)
	}
	revokePeer(peer, 7800)
	revokeSource(source, 7801)
	logged, _ := os.ReadFile(log)
	want := `add|set|inet|coolify_cluster|volume_transfers|{ type ipv4_addr . inet_service ; }|
list|chain|inet|coolify_cluster|input|
insert|rule|inet|coolify_cluster|input|iifname|"wg0"|ip|saddr|.|tcp|dport|@volume_transfers|accept|
add|element|inet|coolify_cluster|volume_transfers|{ 10.0.0.2 . 7800 }|
add|set|inet|coolify_cluster|volume_transfer_sources|{ type ipv4_addr . inet_service ; }|
list|chain|inet|coolify_cluster|output|
insert|rule|inet|coolify_cluster|output|oifname|"wg0"|ip|daddr|.|tcp|dport|@volume_transfer_sources|accept|
add|element|inet|coolify_cluster|volume_transfer_sources|{ 10.0.0.3 . 7801 }|
delete|element|inet|coolify_cluster|volume_transfers|{ 10.0.0.2 . 7800 }|
delete|element|inet|coolify_cluster|volume_transfer_sources|{ 10.0.0.3 . 7801 }|
`
	if string(logged) != want {
		t.Fatalf("nft calls:\n%s", logged)
	}
}

func TestARefusedFluxDownloadNamesTheRefusal(t *testing.T) {
	flux := controltest.StartFlux(t, controltest.FluxOptions{})
	node := controltest.NewNode(t)
	node.ControlTLS = &config.ControlTLSConfig{CaPath: filepath.Join(t.TempDir(), "ca.pem"), TrustBundleVersion: 1, AllowPlaintext: true}
	controltest.Connect(t, controltest.NewAgent(t, node, control.Features{}), flux.Assignment())
	flux.Accept(t)
	for deadline := time.Now().Add(controltest.Timeout); ; time.Sleep(10 * time.Millisecond) {
		if _, ok := control.CurrentFluxLink(); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no Flux link")
		}
	}
	// The fake Flux does not implement Agent.Download.
	err := fluxDownload("transfer-1", func([]byte) error { return nil })
	if want := "Flux refused the download: method Download not implemented"; errorText(err) != want {
		t.Fatalf("got %q, want %q", errorText(err), want)
	}
}
