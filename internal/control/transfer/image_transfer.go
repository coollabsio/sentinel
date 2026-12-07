package transfer

// Local image moves between Nodes (decision 0030 of Coolify). The source
// Node exports one image with `podman save --format oci-dir --uncompressed`
// and serves the export read-only with the OCI distribution API on its
// WireGuard address (`image.serve.v1`). The target Node pulls it with
// `podman pull` (`image.fetch.v1`). The layers of the export are
// uncompressed, so their digests are the DiffIDs, and Podman skips each
// layer that it already has. The image ID stays the same; the manifest
// digest does not.
//
// The serves of one image (one for each target Node) share one export of
// it, which stays on disk until the last of them stops. Each serve has its
// own port, secret, and repository name.
//
// The server speaks plain HTTP/1.1, one request per connection, and only
// `GET` and `HEAD`. The WireGuard link encrypts it, and only the target Node
// can reach the port. It asks for HTTP Basic auth (user `coolify`, password
// the secret) and also takes the secret as a Bearer token.

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/registry"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	// exportDir holds one export per image. On disk, not on the `/run`
	// tmpfs: an export is as large as the uncompressed image.
	exportDirName = "var/lib/coolify/image-transfer"
	// fetchDir holds the pull login of one fetch, on the host `/run` (tmpfs).
	fetchDirName     = "run/coolify-image-fetch"
	transferUser     = "coolify"
	repositoryPrefix = "coolify-transfer/"
	// saveTimeout is below the 10 minutes that Flux waits for `image.serve`.
	saveTimeout      = 9 * time.Minute
	pullTimeout      = 2 * time.Hour
	fetchRetention   = 24 * time.Hour
	fetchMaxEntries  = 256
	maxConnections   = 16
	serverReadLimit  = 30 * time.Second
	serverWriteLimit = 5 * time.Minute
	maxRequestHead   = 16 * 1024
	acceptPoll       = 100 * time.Millisecond
	ociManifest      = "application/vnd.oci.image.manifest.v1+json"
	// exportReserveBytes is the free disk that the export must leave, so
	// that the Node keeps working.
	exportReserveBytes uint64 = 1024 * 1024 * 1024
)

// validDigest reports whether value is `sha256:` and 64 lowercase hex
// digits.
func validDigest(value string) bool {
	hexDigits, ok := strings.CutPrefix(value, "sha256:")
	return ok && validSHA256Hex(hexDigits)
}

// repositoryOf is the repository of a transfer. A registry repository name
// must be lowercase.
func repositoryOf(transferID string) string {
	return repositoryPrefix + strings.ToLower(transferID)
}

func validRepository(value string) bool {
	id, ok := strings.CutPrefix(value, repositoryPrefix)
	return ok && validTransferID(id) && strings.ToLower(id) == id
}

// exportDir is the shared export of an image ID (`sha256:<hex>`).
func exportDir(root, imageID string) (string, bool) {
	if !validDigest(imageID) {
		return "", false
	}
	return filepath.Join(root, exportDirName, "image-"+imageID[len("sha256:"):]), true
}

// imageSize is the uncompressed size of a local image, as
// `podman save --uncompressed` writes it.
func imageSize(podman, image string) (uint64, bool) {
	output, err := host.OutputWithTimeout(exec.Command(podman, "image", "inspect", "--format", "{{.Size}}", image), host.PodmanQueryTimeout)
	if err != nil || !output.Success {
		return 0, false
	}
	return parseU64(host.TrimmedLossy(output.Stdout))
}

func ensureExportSpace(imageBytes, availableBytes uint64) error {
	needed := saturatingAdd(imageBytes, exportReserveBytes)
	if availableBytes >= needed {
		return nil
	}
	return fmt.Errorf("The server has %s free, but the copy of the image needs %s (the uncompressed image and 1 GiB that stays free). Free disk space, then try again.",
		host.HumanBytes(availableBytes), host.HumanBytes(needed))
}

func createPrivateDir(path string) error {
	if os.MkdirAll(path, 0o700) != nil {
		return errors.New("The transfer directory could not be created.")
	}
	return nil
}

func removeDir(path string) {
	if err := os.RemoveAll(path); err != nil {
		slog.Warn("could not remove an image transfer directory", "error", err)
	}
}

// removeImageTransferLeftovers removes the exports and pull logins of an
// earlier Sentinel process.
func (u *unit) removeImageTransferLeftovers() {
	for _, directory := range []string{filepath.Join(u.node.Root, exportDirName), filepath.Join(u.node.Root, fetchDirName)} {
		entries, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			removeDir(filepath.Join(directory, entry.Name()))
		}
	}
}

func (u *unit) restoreImageFirewall() {
	type allow struct {
		iface   string
		address netip.Addr
		port    uint16
	}
	var serves []allow
	u.imageServes.Lock()
	for _, serve := range u.imageServes.m {
		if serve.root == "/" {
			serves = append(serves, allow{serve.iface, serve.peerIP, serve.port})
		}
	}
	u.imageServes.Unlock()
	for _, serve := range serves {
		if err := allowPeer(serve.iface, serve.address, serve.port); err != nil {
			slog.Warn("could not restore an image transfer firewall rule", "error", err, "port", serve.port)
		}
	}
	var fetches []allow
	u.fetches.Lock()
	for _, fetch := range u.fetches.m {
		if fetch.host && fetch.progress.state() == passRunning {
			fetches = append(fetches, allow{fetch.iface, fetch.source.address, fetch.source.port})
		}
	}
	u.fetches.Unlock()
	for _, fetch := range fetches {
		if err := allowSource(fetch.iface, fetch.address, fetch.port); err != nil {
			slog.Warn("could not restore an image transfer firewall rule", "error", err, "port", fetch.port)
		}
	}
}

// ---------------------------------------------------------------------------
// Shared exports

// sharedExport is a finished export and the uncompressed size of its image.
type sharedExport struct {
	export    *imageExport
	sizeBytes uint64
}

// exportSlot is locked while Podman writes the export, so a second serve of
// the image waits for it instead of exporting again. It stays empty when the
// export failed; the next serve then tries again.
type exportSlot struct {
	mu     sync.Mutex
	shared *sharedExport
}

// exportEntry counts the serves that use one export directory.
type exportEntry struct {
	references int
	slot       *exportSlot
}

// exportLease is one reference to a shared export. The last release removes
// the directory.
type exportLease struct {
	u    *unit
	dir  string
	once sync.Once
}

func (l *exportLease) release() {
	l.once.Do(func() {
		l.u.exports.Lock()
		defer l.u.exports.Unlock()
		entry := l.u.exports.m[l.dir]
		if entry == nil {
			return
		}
		entry.references = max(entry.references-1, 0)
		if entry.references == 0 {
			delete(l.u.exports.m, l.dir)
			// Under the lock, so that a new export of the image cannot start
			// in the directory while it is removed.
			removeDir(l.dir)
		}
	})
}

// acquireExport returns the export in dir, and runs export to write it when
// no other serve has it. export runs without the unit locks.
func (u *unit) acquireExport(dir string, export func(dir string) (*sharedExport, error)) (*exportLease, *sharedExport, error) {
	u.exports.Lock()
	entry := u.exports.m[dir]
	if entry == nil {
		entry = &exportEntry{slot: &exportSlot{}}
		u.exports.m[dir] = entry
	}
	entry.references++
	slot := entry.slot
	u.exports.Unlock()
	lease := &exportLease{u: u, dir: dir}

	slot.mu.Lock()
	if slot.shared != nil {
		shared := slot.shared
		slot.mu.Unlock()
		return lease, shared, nil
	}
	shared, err := export(dir)
	if err != nil {
		slot.mu.Unlock()
		lease.release()
		return nil, nil, err
	}
	slot.shared = shared
	slot.mu.Unlock()
	return lease, shared, nil
}

// saveExport writes the export of the image imageID (`sha256:<hex>`) to dir
// with `podman save`, after a check that the disk has room for it. It saves
// by the ID, not the tag, so that the export is the image of its directory
// even when the tag moved meanwhile.
func saveExport(podman, imageID, dir string) (*sharedExport, error) {
	image := strings.TrimPrefix(imageID, "sha256:")
	removeDir(dir)
	// The export is a full uncompressed copy of the image: check the disk
	// first, so that a transfer never fills it.
	size, sized := imageSize(podman, image)
	if sized {
		if available, ok := host.AvailableBytes(dir); ok {
			if err := ensureExportSpace(size, available); err != nil {
				return nil, err
			}
		}
	}
	if err := createPrivateDir(dir); err != nil {
		return nil, err
	}
	export, err := func() (*imageExport, error) {
		oci := filepath.Join(dir, "oci")
		output, err := host.OutputWithTimeout(exec.Command(podman, "save", "--format", "oci-dir", "--uncompressed", "--output", oci, image), saveTimeout)
		if err != nil {
			return nil, errors.New(host.PodmanFailure(err))
		}
		if !output.Success {
			return nil, errors.New(registry.StderrOr(output.Stderr, "Podman could not export the image."))
		}
		return readExport(oci)
	}()
	if err != nil {
		removeDir(dir)
		return nil, err
	}
	return &sharedExport{export: export, sizeBytes: size}, nil
}

// ---------------------------------------------------------------------------
// image.serve.v1

// imageServe is a served export. Its worker goroutine owns the listener and
// the reference to the shared export, and removes the firewall element when
// it stops.
type imageServe struct {
	generation uint64
	root       string
	image      string
	peerIP     netip.Addr
	secret     [32]byte
	iface      string
	address    netip.Addr
	port       uint16
	repository string
	digest     string
	imageID    string
	sizeBytes  uint64
	bytesSent  *atomic.Uint64
	deadline   *atomic.Int64
	stop       *atomic.Bool
	stopped    chan struct{}
}

func (u *unit) imageServingPorts() map[uint16]bool {
	u.imageServes.Lock()
	defer u.imageServes.Unlock()
	ports := make(map[uint16]bool, len(u.imageServes.m))
	for _, serve := range u.imageServes.m {
		ports[serve.port] = true
	}
	return ports
}

func validateImageServe(request *controlv1.ImageServeRequest) error {
	if !validTransferID(request.GetTransferId()) {
		return errors.New("The transfer ID is invalid.")
	}
	if request.GetStop() {
		return nil
	}
	if !host.ValidLocalImage(request.GetImage()) {
		return errors.New("The image must be a localhost/ image.")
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

// stopImageServe stops a serve and returns the bytes that it sent, 0 when
// nothing ran.
func (u *unit) stopImageServe(transferID string) uint64 {
	u.imageServes.Lock()
	serve := u.imageServes.m[transferID]
	delete(u.imageServes.m, transferID)
	u.imageServes.Unlock()
	if serve == nil {
		return 0
	}
	serve.stop.Store(true)
	<-serve.stopped
	return serve.bytesSent.Load()
}

func (u *unit) serveImage(request *controlv1.ImageServeRequest) (*controlv1.ImageServeResult, error) {
	if err := validateImageServe(request); err != nil {
		return nil, err
	}
	if request.GetStop() {
		return &controlv1.ImageServeResult{BytesSent: u.stopImageServe(request.GetTransferId())}, nil
	}
	peerIP, _ := host.ParseIPv4(request.GetPeerIp())
	secret := digest(request.GetSecret())
	u.imageServes.Lock()
	if serve := u.imageServes.m[request.GetTransferId()]; serve != nil {
		defer u.imageServes.Unlock()
		if serve.image != request.GetImage() || serve.peerIP != peerIP || serve.secret != secret {
			return nil, errors.New("The transfer ID is already used for another image.")
		}
		storeMax(serve.deadline, request.GetExpiresAtUnixMs())
		return &controlv1.ImageServeResult{
			Address:    serve.address.String(),
			Port:       uint32(serve.port),
			Repository: serve.repository,
			Digest:     serve.digest,
			ImageId:    serve.imageID,
			SizeBytes:  serve.sizeBytes,
			BytesSent:  serve.bytesSent.Load(),
		}, nil
	}
	u.imageServes.Unlock()
	return u.startImageServe(request, peerIP, secret)
}

func (u *unit) startImageServe(request *controlv1.ImageServeRequest, peerIP netip.Addr, secret [32]byte) (*controlv1.ImageServeResult, error) {
	m, err := u.readMesh()
	if err != nil {
		return nil, err
	}
	if _, err := m.peerNode(request.GetPeerIp()); err != nil {
		return nil, err
	}
	podman := u.node.Podman
	imageID := host.ImageID(podman, request.GetImage())
	if imageID == "" {
		return nil, errors.New("The image is not on this Node anymore.")
	}
	directory, ok := exportDir(u.node.Root, imageID)
	if !ok {
		return nil, errors.New("Podman returned an invalid image ID.")
	}
	lease, shared, err := u.acquireExport(directory, func(dir string) (*sharedExport, error) {
		return saveExport(podman, imageID, dir)
	})
	if err != nil {
		return nil, err
	}
	repository := repositoryOf(request.GetTransferId())
	listener, err := u.bind(m.address)
	if err != nil {
		lease.release()
		return nil, err
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	if u.host() {
		if err := allowPeer(m.iface, peerIP, port); err != nil {
			listener.Close()
			lease.release()
			return nil, err
		}
	}
	result := &controlv1.ImageServeResult{
		Address:    m.address.String(),
		Port:       uint32(port),
		Repository: repository,
		Digest:     shared.export.manifestDigest,
		ImageId:    imageID,
		SizeBytes:  shared.sizeBytes,
	}

	serve := &imageServe{
		generation: u.generation.Add(1),
		root:       u.node.Root,
		image:      request.GetImage(),
		peerIP:     peerIP,
		secret:     secret,
		iface:      m.iface,
		address:    m.address,
		port:       port,
		repository: repository,
		digest:     result.Digest,
		imageID:    imageID,
		sizeBytes:  result.SizeBytes,
		bytesSent:  new(atomic.Uint64),
		deadline:   new(atomic.Int64),
		stop:       new(atomic.Bool),
		stopped:    make(chan struct{}),
	}
	serve.deadline.Store(request.GetExpiresAtUnixMs())
	transferID := request.GetTransferId()
	go func() {
		defer close(serve.stopped)
		runServer(listener, shared.export, repository, secret, serve.deadline, serve.stop, serve.bytesSent)
		slog.Info("image transfer stopped", "transfer_id", transferID)
		if serve.root == "/" {
			revokePeer(peerIP, port)
		}
		u.imageServes.Lock()
		if current := u.imageServes.m[transferID]; current != nil && current.generation == serve.generation {
			delete(u.imageServes.m, transferID)
		}
		u.imageServes.Unlock()
		lease.release()
	}()
	u.imageServes.Lock()
	u.imageServes.m[transferID] = serve
	u.imageServes.Unlock()
	return result, nil
}

// bind listens on the first free transfer port that no volume or image
// transfer of this process uses.
func (u *unit) bind(address netip.Addr) (*net.TCPListener, error) {
	used := u.imageServingPorts()
	for port := range u.volumeServingPorts() {
		used[port] = true
	}
	for port := host.TransferPortFirst; port <= host.TransferPortLast; port++ {
		if used[port] {
			continue
		}
		listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, port)))
		if err == nil {
			return listener, nil
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		return nil, errors.New("The image transfer server could not be started.")
	}
	return nil, errors.New("No transfer port is free.")
}

// imageExport is the OCI layout that `podman save --format oci-dir` wrote,
// with one image.
type imageExport struct {
	dir               string
	manifestDigest    string
	manifestMediaType string
	// blobs are the config and the layers.
	blobs map[string]bool
}

func readExport(dir string) (*imageExport, error) {
	invalid := errors.New("Podman wrote an invalid image export.")
	readJSON := func(path string) (any, error) {
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, invalid
		}
		value, ok := parseJSON(contents)
		if !ok {
			return nil, invalid
		}
		return value, nil
	}
	index, err := readJSON(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, err
	}
	manifests, _ := field(index, "manifests").([]any)
	if len(manifests) == 0 {
		return nil, invalid
	}
	entry := manifests[0]
	manifestDigest, _ := field(entry, "digest").(string)
	if !validDigest(manifestDigest) {
		return nil, invalid
	}
	manifest, err := readJSON(blobPath(dir, manifestDigest))
	if err != nil {
		return nil, err
	}
	mediaTypeValue, present := lookup(manifest, "mediaType")
	if !present {
		mediaTypeValue = field(entry, "mediaType")
	}
	mediaType, ok := mediaTypeValue.(string)
	if !ok {
		mediaType = ociManifest
	}
	if mediaType != ociManifest {
		return nil, invalid
	}
	var descriptors []any
	if config, present := lookup(manifest, "config"); present {
		descriptors = append(descriptors, config)
	}
	if layers, ok := field(manifest, "layers").([]any); ok {
		descriptors = append(descriptors, layers...)
	}
	blobs := make(map[string]bool, len(descriptors))
	for _, descriptor := range descriptors {
		blob, _ := field(descriptor, "digest").(string)
		if !validDigest(blob) {
			return nil, invalid
		}
		if info, err := os.Stat(blobPath(dir, blob)); err != nil || !info.Mode().IsRegular() {
			return nil, invalid
		}
		blobs[blob] = true
	}
	return &imageExport{dir: dir, manifestDigest: manifestDigest, manifestMediaType: mediaType, blobs: blobs}, nil
}

// parseJSON parses one JSON value, like serde_json::from_slice: valid UTF-8
// and nothing but white space after it.
func parseJSON(contents []byte) (any, bool) {
	if !utf8.Valid(contents) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	var value any
	if decoder.Decode(&value) != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return value, true
}

// lookup is the member name of value when value is an object.
func lookup(value any, name string) (any, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false
	}
	member, present := object[name]
	return member, present
}

func field(value any, name string) any {
	member, _ := lookup(value, name)
	return member
}

// blobPath is the file of a blob. The caller checks the digest.
func blobPath(dir, digest string) string {
	return filepath.Join(dir, "blobs/sha256", digest[len("sha256:"):])
}

// connections are the open connections of one server, so a stop can end
// them: the firewall accepts established connections after the element is
// gone.
type connections struct {
	mu   sync.Mutex
	next uint64
	open map[uint64]*net.TCPConn
}

func runServer(listener *net.TCPListener, export *imageExport, repository string, secret [32]byte, deadline *atomic.Int64, stop *atomic.Bool, bytesSent *atomic.Uint64) {
	open := &connections{open: make(map[uint64]*net.TCPConn)}
	var active atomic.Int64
	for !stop.Load() && deadline.Load() > host.NowMillis() {
		_ = listener.SetDeadline(time.Now().Add(acceptPoll))
		conn, err := listener.AcceptTCP()
		if err != nil {
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				slog.Warn("the image transfer server could not accept a connection", "error", err)
				time.Sleep(acceptPoll)
			}
			continue
		}
		if active.Load() >= maxConnections {
			conn.Close()
			continue
		}
		open.mu.Lock()
		id := open.next
		open.next++
		open.open[id] = conn
		open.mu.Unlock()
		active.Add(1)
		go func() {
			handleConnection(conn, export, repository, secret, bytesSent)
			open.mu.Lock()
			delete(open.open, id)
			open.mu.Unlock()
			active.Add(-1)
		}()
	}
	listener.Close()
	open.mu.Lock()
	for _, conn := range open.open {
		_ = conn.CloseRead()
		_ = conn.CloseWrite()
	}
	open.mu.Unlock()
}

// timedConn gives each read and each write of a connection its own timeout.
type timedConn struct{ conn *net.TCPConn }

func (c timedConn) Read(p []byte) (int, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(serverReadLimit))
	return c.conn.Read(p)
}

func (c timedConn) Write(p []byte) (int, error) {
	_ = c.conn.SetWriteDeadline(time.Now().Add(serverWriteLimit))
	return c.conn.Write(p)
}

func handleConnection(conn *net.TCPConn, export *imageExport, repository string, secret [32]byte, bytesSent *atomic.Uint64) {
	defer conn.Close()
	stream := timedConn{conn}
	head, kind := readHead(stream)
	// `podman pull --tls-verify=false` tries HTTPS first and uses HTTP when
	// the handshake fails, so it must fail at once.
	if kind == headTLS {
		return
	}
	var response *registryResponse
	if request, ok := parseRequest(head); ok {
		authorization, present := request.authorization()
		response = route(export, repository, request.method, request.path, present && authorized(authorization, secret))
	} else {
		response = errorResponse(400, "UNSUPPORTED", "The request is invalid.")
	}
	_ = writeResponse(stream, response, response.headOnly, bytesSent)
	_ = conn.CloseRead()
	_ = conn.CloseWrite()
}

type headKind int

const (
	headHTTP headKind = iota
	// headTLS is a TLS ClientHello: a handshake record starts with 0x16.
	headTLS
	headInvalid
)

func readHead(stream io.Reader) (string, headKind) {
	var head []byte
	buffer := make([]byte, 2048)
	for {
		read, _ := stream.Read(buffer)
		if read == 0 {
			return "", headInvalid
		}
		head = append(head, buffer[:read]...)
		if head[0] == 0x16 {
			return "", headTLS
		}
		if end := bytes.Index(head, []byte("\r\n\r\n")); end >= 0 {
			if !utf8.Valid(head[:end]) {
				return "", headInvalid
			}
			return string(head[:end]), headHTTP
		}
		if len(head) > maxRequestHead {
			return "", headInvalid
		}
	}
}

type registryRequest struct {
	method  string
	path    string
	headers []string
}

func parseRequest(head string) (registryRequest, bool) {
	lines := strings.Split(head, "\r\n")
	parts := strings.Split(lines[0], " ")
	if len(parts) < 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return registryRequest{}, false
	}
	path := parts[1]
	if end := strings.IndexAny(path, "?#"); end >= 0 {
		path = path[:end]
	}
	return registryRequest{method: parts[0], path: path, headers: lines[1:]}, true
}

// authorization is the value of the first Authorization header.
func (r registryRequest) authorization() (string, bool) {
	for _, line := range r.headers {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "authorization") {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

// authorized checks `Basic base64(coolify:<secret>)` or `Bearer <secret>`.
func authorized(header string, secret [32]byte) bool {
	scheme, value, ok := strings.Cut(header, " ")
	if !ok {
		return false
	}
	var password string
	switch {
	case strings.EqualFold(scheme, "basic"):
		encoded := strings.TrimSpace(value)
		if strings.ContainsAny(encoded, "\r\n") {
			return false
		}
		credentials, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || !utf8.Valid(credentials) {
			return false
		}
		user, given, ok := strings.Cut(string(credentials), ":")
		if !ok || user != transferUser {
			return false
		}
		password = given
	case strings.EqualFold(scheme, "bearer"):
		password = strings.TrimSpace(value)
	default:
		return false
	}
	given := digest(password)
	return subtle.ConstantTimeCompare(given[:], secret[:]) == 1
}

type header struct{ name, value string }

type registryResponse struct {
	status  int
	headers []header
	// Either body or file is the body.
	body     []byte
	file     string
	headOnly bool
}

func errorResponse(status int, code, message string) *registryResponse {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": message}}})
	return &registryResponse{
		status:  status,
		headers: []header{{"Content-Type", "application/json"}},
		body:    bytes.TrimSuffix(body.Bytes(), []byte("\n")),
	}
}

func blobResponse(path, mediaType, digest string) *registryResponse {
	return &registryResponse{
		status:  200,
		headers: []header{{"Content-Type", mediaType}, {"Docker-Content-Digest", digest}},
		file:    path,
	}
}

func route(export *imageExport, repository, method, path string, authorized bool) *registryResponse {
	response := routeGet(export, repository, method, path, authorized)
	response.headOnly = method == "HEAD"
	return response
}

func routeGet(export *imageExport, served, method, path string, authorized bool) *registryResponse {
	if method != "GET" && method != "HEAD" {
		response := errorResponse(405, "UNSUPPORTED", "Only GET and HEAD are allowed.")
		response.headers = append(response.headers, header{"Allow", "GET, HEAD"})
		return response
	}
	if !authorized {
		response := errorResponse(401, "UNAUTHORIZED", "Authentication is required.")
		response.headers = append(response.headers, header{"WWW-Authenticate", `Basic realm="coolify-image-transfer"`})
		return response
	}
	if path == "/v2/" || path == "/v2" {
		return &registryResponse{status: 200, headers: []header{{"Content-Type", "application/json"}}, body: []byte("{}")}
	}
	rest, ok := strings.CutPrefix(path, "/v2/")
	if !ok {
		return errorResponse(404, "NOT_FOUND", "Not found.")
	}
	if repository, reference, ok := cutLast(rest, "/manifests/"); ok {
		if repository != served {
			return errorResponse(404, "NAME_UNKNOWN", "The repository is unknown.")
		}
		if reference != export.manifestDigest && reference != "latest" {
			return errorResponse(404, "MANIFEST_UNKNOWN", "The manifest is unknown.")
		}
		return blobResponse(blobPath(export.dir, export.manifestDigest), export.manifestMediaType, export.manifestDigest)
	}
	if repository, blob, ok := cutLast(rest, "/blobs/"); ok {
		if repository != served {
			return errorResponse(404, "NAME_UNKNOWN", "The repository is unknown.")
		}
		if !validDigest(blob) || !export.blobs[blob] {
			return errorResponse(404, "BLOB_UNKNOWN", "The blob is unknown.")
		}
		return blobResponse(blobPath(export.dir, blob), "application/octet-stream", blob)
	}
	return errorResponse(404, "NOT_FOUND", "Not found.")
}

// cutLast is Rust's str::rsplit_once.
func cutLast(s, separator string) (before, after string, found bool) {
	i := strings.LastIndex(s, separator)
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+len(separator):], true
}

func reason(status int) string {
	switch status {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	}
	return "Internal Server Error"
}

func writeResponse(stream io.Writer, response *registryResponse, headOnly bool, bytesSent *atomic.Uint64) error {
	var file *os.File
	var length int64
	if response.file != "" {
		opened, err := os.Open(response.file)
		if err != nil {
			response = errorResponse(404, "BLOB_UNKNOWN", "The blob is unknown.")
		} else {
			defer opened.Close()
			info, err := opened.Stat()
			if err != nil {
				return err
			}
			file, length = opened, info.Size()
		}
	}
	if file == nil {
		length = int64(len(response.body))
	}
	var head strings.Builder
	fmt.Fprintf(&head, "HTTP/1.1 %d %s\r\n", response.status, reason(response.status))
	for _, h := range append(response.headers, header{"Docker-Distribution-API-Version", "registry/2.0"}) {
		fmt.Fprintf(&head, "%s: %s\r\n", h.name, h.value)
	}
	fmt.Fprintf(&head, "Content-Length: %d\r\nConnection: close\r\n\r\n", length)
	if _, err := io.WriteString(stream, head.String()); err != nil || headOnly {
		return err
	}
	if file == nil {
		_, err := stream.Write(response.body)
		return err
	}
	// Blob and manifest bodies count as sent bytes while they go out.
	buffer := make([]byte, 64*1024)
	for {
		read, err := file.Read(buffer)
		if read > 0 {
			if _, err := stream.Write(buffer[:read]); err != nil {
				return err
			}
			bytesSent.Add(uint64(read))
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// image.fetch.v1

type fetchProgress struct {
	mu         sync.Mutex
	pass       passState
	err        string
	imageID    string
	finishedAt time.Time
	// A failure was returned to Coolify; the next request starts again.
	failureReported bool
}

func (p *fetchProgress) state() passState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pass
}

func (p *fetchProgress) snapshot() *controlv1.ImageFetchResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pass == passFailed {
		p.failureReported = true
	}
	return &controlv1.ImageFetchResult{State: p.pass.String(), Error: p.err, ImageId: p.imageID}
}

type fetch struct {
	source endpoint
	iface  string
	// host: runs on the host, so the output allow is in the host firewall.
	host       bool
	repository string
	digest     string
	image      string
	imageID    string
	secret     [32]byte
	progress   *fetchProgress
}

func validateFetch(request *controlv1.ImageFetchRequest) error {
	if !validTransferID(request.GetTransferId()) {
		return errors.New("The transfer ID is invalid.")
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
	if !validRepository(request.GetRepository()) {
		return errors.New("The transfer repository is invalid.")
	}
	if !validDigest(request.GetDigest()) {
		return errors.New("The manifest digest is invalid.")
	}
	if !host.ValidLocalImage(request.GetImage()) {
		return errors.New("The image must be a localhost/ image.")
	}
	if !validDigest(request.GetImageId()) {
		return errors.New("The image ID is invalid.")
	}
	return nil
}

func podmanRun(podman string, fallback string, arguments ...string) (string, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, arguments...), host.PodmanQueryTimeout)
	if err != nil {
		return "", errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return "", errors.New(registry.StderrOr(output.Stderr, fallback))
	}
	return host.TrimmedLossy(output.Stdout), nil
}

func (u *unit) fetchImage(request *controlv1.ImageFetchRequest) (*controlv1.ImageFetchResult, error) {
	if err := validateFetch(request); err != nil {
		return nil, err
	}
	sourceAddress, _ := host.ParseIPv4(request.GetSourceAddress())
	source := endpoint{sourceAddress, uint16(request.GetSourcePort())}
	secret := digest(request.GetSecret())
	transferID := request.GetTransferId()
	podman := u.node.Podman

	u.fetches.Lock()
	locked := true
	defer func() {
		if locked {
			u.fetches.Unlock()
		}
	}()
	pruneFinished(u.fetches.m, func(f *fetch) (time.Time, bool) {
		f.progress.mu.Lock()
		defer f.progress.mu.Unlock()
		return f.progress.finishedAt, !f.progress.finishedAt.IsZero()
	}, fetchRetention, fetchMaxEntries)
	if existing := u.fetches.m[transferID]; existing != nil {
		if existing.source != source || existing.repository != request.GetRepository() || existing.digest != request.GetDigest() ||
			existing.image != request.GetImage() || existing.imageID != request.GetImageId() || existing.secret != secret {
			return nil, errors.New("The transfer ID is already used for another image.")
		}
		existing.progress.mu.Lock()
		restart := existing.progress.pass == passFailed && existing.progress.failureReported
		existing.progress.mu.Unlock()
		if !restart {
			return existing.progress.snapshot(), nil
		}
	}
	hexID := request.GetImageId()[len("sha256:"):]
	if host.ImageID(podman, hexID) == request.GetImageId() {
		if _, err := podmanRun(podman, "Podman could not tag the image.", "tag", hexID, request.GetImage()); err != nil {
			return nil, err
		}
		delete(u.fetches.m, transferID)
		return &controlv1.ImageFetchResult{State: passSucceeded.String(), ImageId: request.GetImageId()}, nil
	}
	m, err := u.readMesh()
	if err != nil {
		return nil, err
	}
	if _, err := m.peerNode(request.GetSourceAddress()); err != nil {
		return nil, err
	}
	onHost := u.host()
	progress := &fetchProgress{pass: passRunning}
	u.fetches.m[transferID] = &fetch{
		source:     source,
		iface:      m.iface,
		host:       onHost,
		repository: request.GetRepository(),
		digest:     request.GetDigest(),
		image:      request.GetImage(),
		imageID:    request.GetImageId(),
		secret:     secret,
		progress:   progress,
	}
	u.fetches.Unlock()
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

	root := u.node.Root
	go func() {
		err := pull(root, podman, request)
		if onHost {
			revokeSource(source.address, source.port)
		}
		if err != nil {
			slog.Warn("an image fetch failed", "transfer_id", transferID, "error", err)
		}
		progress.mu.Lock()
		defer progress.mu.Unlock()
		if err == nil {
			progress.pass = passSucceeded
			progress.imageID = request.GetImageId()
		} else {
			progress.pass = passFailed
			progress.err = err.Error()
		}
		progress.finishedAt = time.Now()
	}()
	return progress.snapshot(), nil
}

func redact(message, secret string) string {
	return host.TruncateChars(strings.ReplaceAll(message, secret, "[redacted]"), errorMaxChars)
}

// pull pulls the served image, checks its ID, tags it as the image of the
// request, and removes the transfer reference.
func pull(root, podman string, request *controlv1.ImageFetchRequest) error {
	source := request.GetSourceAddress() + ":" + strconv.FormatUint(uint64(request.GetSourcePort()), 10)
	reference := source + "/" + request.GetRepository() + "@" + request.GetDigest()
	dir := filepath.Join(root, fetchDirName, request.GetTransferId())
	removeDir(dir)
	// The pull login is deleted as soon as the pull ends.
	removeLogin := sync.OnceFunc(func() { removeDir(dir) })
	defer removeLogin()
	if err := createPrivateDir(dir); err != nil {
		return err
	}
	auth := filepath.Join(dir, "auth.json")
	file, err := os.OpenFile(auth, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, err = file.Write(registry.LoginAuthFile(source, transferUser, request.GetSecret()))
		file.Close()
	}
	if err != nil {
		return errors.New("The transfer login could not be written.")
	}
	output, err := host.OutputWithTimeout(exec.Command(podman, "pull", "--quiet", "--tls-verify=false", "--authfile", auth, reference), pullTimeout)
	if err != nil {
		return errors.New(host.PodmanFailure(err))
	}
	removeLogin()
	if !output.Success {
		return errors.New(redact(registry.StderrOr(output.Stderr, "Podman could not pull the image."), request.GetSecret()))
	}
	if pulled := host.ImageID(podman, reference); pulled != request.GetImageId() {
		_, _ = podmanRun(podman, "", "rmi", reference)
		if pulled == "" {
			pulled = "unknown"
		}
		return fmt.Errorf("The fetched image has the ID %s, not %s.", pulled, request.GetImageId())
	}
	hexID := request.GetImageId()[len("sha256:"):]
	if _, err := podmanRun(podman, "Podman could not tag the image.", "tag", hexID, request.GetImage()); err != nil {
		return err
	}
	if _, err := podmanRun(podman, "Podman could not remove the transfer reference.", "untag", hexID, reference); err != nil {
		slog.Warn("could not remove the transfer reference of a fetched image", "error", err)
	}
	return nil
}
