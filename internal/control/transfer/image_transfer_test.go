package transfer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/control/controltest"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const testSecret = "0123456789abcdefABCDEF0123456789"

func sha(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

func serveRequest() *controlv1.ImageServeRequest {
	return &controlv1.ImageServeRequest{
		TransferId:      "move-1",
		Image:           "localhost/api:b1",
		PeerIp:          "10.240.0.3",
		Secret:          testSecret,
		ExpiresAtUnixMs: host.NowMillis() + 60_000,
	}
}

func fetchRequest() *controlv1.ImageFetchRequest {
	return &controlv1.ImageFetchRequest{
		TransferId:    "move-1",
		SourceAddress: "10.240.0.2",
		SourcePort:    7800,
		Secret:        testSecret,
		Repository:    "coolify-transfer/move-1",
		Digest:        sha("a"),
		Image:         "localhost/api:b1",
		ImageId:       sha("b"),
	}
}

func errorText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func TestValidatesAServeRequest(t *testing.T) {
	if err := validateImageServe(serveRequest()); err != nil {
		t.Fatal(err)
	}
	if err := validateImageServe(&controlv1.ImageServeRequest{TransferId: "move-1", Stop: true}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		change func(*controlv1.ImageServeRequest)
		error  string
	}{
		{func(r *controlv1.ImageServeRequest) { r.TransferId = "a/b" }, "The transfer ID is invalid."},
		{func(r *controlv1.ImageServeRequest) { r.Image = "ghcr.io/acme/api:b1" }, "The image must be a localhost/ image."},
		{func(r *controlv1.ImageServeRequest) { r.Image = "localhost/api" }, "The image must be a localhost/ image."},
		{func(r *controlv1.ImageServeRequest) { r.PeerIp = "node-2" }, "The peer address is invalid."},
		{func(r *controlv1.ImageServeRequest) { r.Secret = "short" }, "The transfer secret is invalid."},
		{func(r *controlv1.ImageServeRequest) { r.ExpiresAtUnixMs = 1 }, "The transfer has expired."},
	}
	for _, c := range cases {
		request := serveRequest()
		c.change(request)
		if got := errorText(validateImageServe(request)); got != c.error {
			t.Errorf("got %q, want %q", got, c.error)
		}
	}
}

func TestValidatesAFetchRequest(t *testing.T) {
	if err := validateFetch(fetchRequest()); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		change func(*controlv1.ImageFetchRequest)
		error  string
	}{
		{func(r *controlv1.ImageFetchRequest) { r.TransferId = "" }, "The transfer ID is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.SourceAddress = "::1" }, "The source address is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.SourcePort = 5443 }, "The source port is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.Secret = strings.Repeat("a-b", 20) }, "The transfer secret is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.Repository = "coolify-transfer/Move-1" }, "The transfer repository is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.Repository = "library/nginx" }, "The transfer repository is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.Digest = "sha256:abc" }, "The manifest digest is invalid."},
		{func(r *controlv1.ImageFetchRequest) { r.Image = "localhost/api:b1 --tls-verify=false" }, "The image must be a localhost/ image."},
		{func(r *controlv1.ImageFetchRequest) { r.ImageId = sha("B") }, "The image ID is invalid."},
	}
	for _, c := range cases {
		request := fetchRequest()
		c.change(request)
		if got := errorText(validateFetch(request)); got != c.error {
			t.Errorf("got %q, want %q", got, c.error)
		}
	}
}

func TestNeedsTheImageAndAReserveOfFreeDisk(t *testing.T) {
	const gib uint64 = 1024 * 1024 * 1024
	if err := ensureExportSpace(2*gib, 3*gib); err != nil {
		t.Fatal(err)
	}
	err := ensureExportSpace(2*gib, 3*gib-1)
	if err == nil || !(strings.Contains(err.Error(), "3.0 GiB free") || strings.Contains(err.Error(), "needs 3.0 GiB")) {
		t.Fatalf("got %v", err)
	}
	if ensureExportSpace(^uint64(0), ^uint64(0)-1) == nil {
		t.Fatal("a full disk passed")
	}
}

func TestNamesTheRepositoryInLowercase(t *testing.T) {
	if got := repositoryOf("Move-1"); got != "coolify-transfer/move-1" {
		t.Fatalf("got %q", got)
	}
	if !validRepository(repositoryOf("Move-1")) {
		t.Fatal("the repository is invalid")
	}
}

func TestAcceptsOnlyTheTransferSecret(t *testing.T) {
	secret := digest(testSecret)
	basic := func(credentials string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	}
	for header, want := range map[string]bool{
		basic("coolify:" + testSecret): true,
		"Bearer " + testSecret:         true,
		"bearer " + testSecret:         true,
		basic("root:" + testSecret):    false,
		basic("coolify:wrong"):         false,
		"Bearer wrong":                 false,
		testSecret:                     false,
		"Basic !!!":                    false,
	} {
		if authorized(header, secret) != want {
			t.Errorf("%q: want %v", header, want)
		}
	}
}

func TestRedactsTheSecretFromErrors(t *testing.T) {
	if got := redact("unauthorized: "+testSecret+" rejected", testSecret); got != "unauthorized: [redacted] rejected" {
		t.Fatalf("got %q", got)
	}
}

// writeExport writes an OCI layout like the one of
// `podman save --format oci-dir` and returns the manifest and layer digests.
func writeExport(t *testing.T, dir string) (string, string) {
	t.Helper()
	blobs := filepath.Join(dir, "blobs/sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	writeBlob := func(contents []byte) string {
		sum := host.Hash(contents)
		if err := os.WriteFile(filepath.Join(blobs, sum), contents, 0o644); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + sum
	}
	config := writeBlob([]byte(`{"rootfs":{}}`))
	layer := writeBlob([]byte("layer tar"))
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ociManifest,
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 13},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer, "size": 9}},
	})
	manifestDigest := writeBlob(manifest)
	index, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests":     []any{map[string]any{"mediaType": ociManifest, "digest": manifestDigest, "size": 1}},
	})
	if err := os.WriteFile(filepath.Join(dir, "index.json"), index, 0o644); err != nil {
		t.Fatal(err)
	}
	return manifestDigest, layer
}

func get(t *testing.T, address, method, path string, auth bool) string {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	authorization := ""
	if auth {
		authorization = "Authorization: Bearer " + testSecret + "\r\n"
	}
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: test\r\n%s\r\n", method, path, authorization)
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(response)
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestServesOnlyTheExportedImageToTheSecret(t *testing.T) {
	dir := t.TempDir()
	manifest, layer := writeExport(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "blobs/sha256", strings.Repeat("c", 64)), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	export, err := readExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if export.manifestDigest != manifest || len(export.blobs) != 2 {
		t.Fatalf("export %+v", export)
	}

	listener := listen(t)
	address := listener.Addr().String()
	deadline, stop, bytesSent := new(atomic.Int64), new(atomic.Bool), new(atomic.Uint64)
	deadline.Store(host.NowMillis() + 60_000)
	done := make(chan struct{})
	go func() {
		runServer(listener, export, repositoryOf("move-1"), digest(testSecret), deadline, stop, bytesSent)
		close(done)
	}()

	ping := get(t, address, "GET", "/v2/", false)
	if !strings.HasPrefix(ping, "HTTP/1.1 401 ") || !strings.Contains(ping, `WWW-Authenticate: Basic realm="coolify-image-transfer"`) {
		t.Fatal(ping)
	}
	if response := get(t, address, "GET", "/v2/", true); !strings.HasPrefix(response, "HTTP/1.1 200 ") {
		t.Fatal(response)
	}

	response := get(t, address, "GET", "/v2/coolify-transfer/move-1/manifests/"+manifest, true)
	body, _ := os.ReadFile(filepath.Join(dir, "blobs/sha256", manifest[7:]))
	if !strings.HasPrefix(response, "HTTP/1.1 200 ") ||
		!strings.Contains(response, "Content-Type: "+ociManifest+"\r\n") ||
		!strings.Contains(response, "Docker-Content-Digest: "+manifest+"\r\n") ||
		!strings.HasSuffix(response, string(body)) {
		t.Fatal(response)
	}
	// Only the manifest body counts so far: no JSON bodies.
	if got := bytesSent.Load(); got != uint64(len(body)) {
		t.Fatalf("bytes sent %d, want %d", got, len(body))
	}

	path := "/v2/coolify-transfer/move-1/blobs/" + layer
	sent := bytesSent.Load()
	head := get(t, address, "HEAD", path, true)
	if !strings.Contains(head, "Content-Length: 9\r\n") || !strings.HasSuffix(head, "\r\n\r\n") {
		t.Fatal(head)
	}
	if bytesSent.Load() != sent {
		t.Fatal("a HEAD counted as sent bytes")
	}
	if response := get(t, address, "GET", path, true); !strings.HasSuffix(response, "\r\n\r\nlayer tar") {
		t.Fatal(response)
	}
	if bytesSent.Load() != sent+9 {
		t.Fatalf("bytes sent %d, want %d", bytesSent.Load(), sent+9)
	}

	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/v2/coolify-transfer/move-1/blobs/" + sha("c"), 404},
		{"GET", "/v2/coolify-transfer/move-1/blobs/sha256:../index.json", 404},
		{"GET", "/v2/coolify-transfer/other/blobs/" + layer, 404},
		{"GET", "/v2/coolify-transfer/move-1/manifests/v1", 404},
		{"PUT", "/v2/coolify-transfer/move-1/blobs/" + layer, 405},
	} {
		if response := get(t, address, c.method, c.path, true); !strings.HasPrefix(response, fmt.Sprintf("HTTP/1.1 %d ", c.status)) {
			t.Errorf("%s %s: %s", c.method, c.path, response)
		}
	}

	// A TLS ClientHello gets no answer and no wait for more bytes.
	started := time.Now()
	tls, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05}); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(tls)
	tls.Close()
	if len(answer) != 0 || time.Since(started) >= serverReadLimit {
		t.Fatalf("answer %q after %v", answer, time.Since(started))
	}

	stop.Store(true)
	<-done
	if conn, err := net.Dial("tcp", address); err == nil {
		conn.Close()
		t.Fatal("the server still accepts connections")
	}
}

func TestStopsServingAtTheDeadline(t *testing.T) {
	dir := t.TempDir()
	writeExport(t, dir)
	export, err := readExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	deadline := new(atomic.Int64)
	deadline.Store(host.NowMillis() + 200)
	started := time.Now()
	runServer(listen(t), export, repositoryOf("move-1"), digest(testSecret), deadline, new(atomic.Bool), new(atomic.Uint64))
	if time.Since(started) >= 5*time.Second {
		t.Fatal("the server ran past its deadline")
	}
}

func TestRejectsAnExportWithAMissingLayer(t *testing.T) {
	dir := t.TempDir()
	_, layer := writeExport(t, dir)
	if err := os.Remove(filepath.Join(dir, "blobs/sha256", layer[7:])); err != nil {
		t.Fatal(err)
	}
	if _, err := readExport(dir); errorText(err) != "Podman wrote an invalid image export." {
		t.Fatalf("got %v", err)
	}
}

// fakeExport writes an export like saveExport, counted in calls.
func fakeExport(t *testing.T, dir string, calls *atomic.Int64) (*sharedExport, error) {
	calls.Add(1)
	if err := createPrivateDir(dir); err != nil {
		return nil, err
	}
	oci := filepath.Join(dir, "oci")
	writeExport(t, oci)
	export, err := readExport(oci)
	if err != nil {
		return nil, err
	}
	return &sharedExport{export: export, sizeBytes: 42}, nil
}

func newTestUnit(t *testing.T) *unit {
	return newUnit(controltest.NewNode(t))
}

func TestNamesTheSharedExportAfterTheImageId(t *testing.T) {
	dir, ok := exportDir("/", sha("a"))
	if want := "/var/lib/coolify/image-transfer/image-" + strings.Repeat("a", 64); !ok || dir != want {
		t.Fatalf("got %q, want %q", dir, want)
	}
	if _, ok := exportDir("/", "sha256:../../etc"); ok {
		t.Fatal("an invalid image ID named an export")
	}
}

func TestSharesOneExportUntilTheLastServeStops(t *testing.T) {
	u := newTestUnit(t)
	dir, _ := exportDir(u.node.Root, sha("a"))
	var calls atomic.Int64
	export := func(dir string) (*sharedExport, error) { return fakeExport(t, dir, &calls) }

	first, firstExport, err := u.acquireExport(dir, export)
	if err != nil {
		t.Fatal(err)
	}
	second, secondExport, err := u.acquireExport(dir, export)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || firstExport != secondExport || secondExport.sizeBytes != 42 {
		t.Fatalf("calls %d, shared %v", calls.Load(), firstExport == secondExport)
	}
	first.release()
	if !exists(filepath.Join(dir, "oci/index.json")) {
		t.Fatal("the export went away with a serve still running")
	}
	second.release()
	if exists(dir) {
		t.Fatal("the export stayed after the last serve")
	}

	// A later serve of the image exports it again.
	third, _, err := u.acquireExport(dir, export)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls %d", calls.Load())
	}
	third.release()
	if exists(dir) {
		t.Fatal("the export stayed after the last serve")
	}
}

func TestExportsAnImageOnceForConcurrentServes(t *testing.T) {
	u := newTestUnit(t)
	dir, _ := exportDir(u.node.Root, sha("b"))
	var calls atomic.Int64
	leases := make([]*exportLease, 3)
	var wait sync.WaitGroup
	for i := range leases {
		wait.Go(func() {
			lease, _, err := u.acquireExport(dir, func(dir string) (*sharedExport, error) {
				time.Sleep(100 * time.Millisecond)
				return fakeExport(t, dir, &calls)
			})
			if err != nil {
				t.Error(err)
				return
			}
			leases[i] = lease
		})
	}
	wait.Wait()
	if calls.Load() != 1 {
		t.Fatalf("calls %d", calls.Load())
	}
	for _, lease := range leases {
		lease.release()
	}
	if exists(dir) {
		t.Fatal("the export stayed after the last serve")
	}
}

func TestAWaitingServeExportsAgainAfterAFailedExport(t *testing.T) {
	u := newTestUnit(t)
	dir, _ := exportDir(u.node.Root, sha("c"))
	var calls atomic.Int64
	_, _, err := u.acquireExport(dir, func(string) (*sharedExport, error) { return nil, errors.New("no disk") })
	if errorText(err) != "no disk" {
		t.Fatalf("got %v", err)
	}
	lease, _, err := u.acquireExport(dir, func(dir string) (*sharedExport, error) { return fakeExport(t, dir, &calls) })
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls %d", calls.Load())
	}
	lease.release()
	if exists(dir) {
		t.Fatal("the export stayed after the last serve")
	}
	u.exports.Lock()
	defer u.exports.Unlock()
	if _, ok := u.exports.m[dir]; ok {
		t.Fatal("the export entry stayed")
	}
}

func TestExportsTheImageByItsId(t *testing.T) {
	root := t.TempDir()
	podman := filepath.Join(root, "podman")
	log := filepath.Join(root, "podman.log")
	script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s'\n[ \"$1\" = save ] && exit 125\necho 1\n", log)
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	dir, _ := exportDir(root, sha("d"))

	if _, err := saveExport(podman, sha("d"), dir); err == nil {
		t.Fatal("a failed save succeeded")
	}
	id := strings.Repeat("d", 64)
	logged, _ := os.ReadFile(log)
	want := fmt.Sprintf("image inspect --format {{.Size}} %s\nsave --format oci-dir --uncompressed --output %s %s\n", id, filepath.Join(dir, "oci"), id)
	if string(logged) != want {
		t.Fatalf("podman calls:\n%s\nwant:\n%s", logged, want)
	}
	if exists(dir) {
		t.Fatal("the failed export stayed")
	}
}
