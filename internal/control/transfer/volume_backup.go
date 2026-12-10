package transfer

// Volume backups to S3 and restores from S3 (decision 0009).
//
// `volume.backup.v1` reads a volume with `tar`, compresses the stream with
// `zstd`, and uploads it as an S3 multipart upload. Coolify creates the
// upload, gives presigned UploadPart URLs, and completes the upload with the
// ETags that Sentinel reports. The Node never gets an S3 key.
//
// `volume.restore.v1` downloads an archive from a presigned GetObject URL
// into a volume and checks its SHA-256 (`download`), and exchanges the data
// of two volumes (`switch`), so a workload gets the restored data under the
// name of its volume. No error contains a URL.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/volumes"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	mib uint64 = 1024 * 1024
	// S3 needs at least 5 MiB for every part but the last.
	partSizeMin = 16 * mib
	partSizeMax = 5 * 1024 * mib
	// maxParts is the S3 limit.
	maxParts uint32 = 10_000
	// The part size makes the used size fit in this many parts. The rest of
	// the S3 limit is for a volume that grows during the backup.
	plannedParts       = 8_000
	maxURLsPerRequest  = 1_000
	urlMaxChars        = 8_192
	urlWait            = 10 * time.Minute
	partAttempts       = 3
	partTimeout        = 30 * time.Minute
	httpReadTimeout    = 5 * time.Minute
	httpConnectTimeout = 30 * time.Second
	podmanTimeout      = 2 * time.Minute
	// A finished backup or restore stays readable this long.
	backupRetention  = 24 * time.Hour
	backupMaxEntries = 64
)

// tarFlags are the same for both directions, so a restore keeps owners,
// modes, and extended attributes.
var tarFlags = []string{"--numeric-owner", "--xattrs", "--xattrs-include=*"}

func validID(value string) bool { return validTransferID(value) }

func validURL(value string) bool {
	return len(value) <= urlMaxChars &&
		(strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://")) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func truncate(message string) string { return host.TruncateChars(message, errorMaxChars) }

// httpError is the message of a failed request without the URL, which
// holds the presigned signature.
func httpError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	message := err.Error()
	if strings.Contains(message, "X-Amz-") {
		return errors.New("The request to the S3 storage failed.")
	}
	return errors.New(truncate(message))
}

// s3ErrorCode is the `<Code>` of an S3 error response. The rest of the body
// can repeat the signature of the URL.
func s3ErrorCode(body string) (string, bool) {
	start := strings.Index(body, "<Code>")
	if start < 0 {
		return "", false
	}
	start += len("<Code>")
	end := strings.Index(body[start:], "</Code>")
	if end < 0 {
		return "", false
	}
	code := body[start : start+end]
	if len(code) > 64 {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if !isASCIIAlphanumeric(code[i]) {
			return "", false
		}
	}
	return code, true
}

func rejected(response *http.Response, what string) error {
	body, _ := io.ReadAll(response.Body)
	if code, ok := s3ErrorCode(host.Lossy(body)); ok {
		return fmt.Errorf("The S3 storage rejected %s with HTTP %d (%s).", what, response.StatusCode, code)
	}
	return fmt.Errorf("The S3 storage rejected %s with HTTP %d.", what, response.StatusCode)
}

// idleTimeoutConn fails a read that waits longer than httpReadTimeout.
type idleTimeoutConn struct{ net.Conn }

func (c idleTimeoutConn) Read(p []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(httpReadTimeout))
	return c.Conn.Read(p)
}

// newHTTPClient follows no redirects and never asks for a compressed body,
// so the checksum covers the bytes of the object.
func newHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: httpConnectTimeout}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return idleTimeoutConn{conn}, nil
			},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
	}
}

func spawnError(err error, program string) error {
	if notFound(err) {
		return fmt.Errorf("%s is not installed on this Node.", program)
	}
	return fmt.Errorf("%s could not be started.", program)
}

// exitCode is the exit code of a command that Wait returned for, or false
// when it did not exit normally.
func exitCode(cmd *exec.Cmd) (int, bool) {
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0 {
		return 0, false
	}
	return cmd.ProcessState.ExitCode(), true
}

func succeeded(cmd *exec.Cmd) bool {
	code, ok := exitCode(cmd)
	return ok && code == 0
}

// drained is the end of the stderr of a command, like tail without a
// fallback.
func drained(stderr *bytes.Buffer) string { return tail(host.Lossy(stderr.Bytes()), "") }

// emptyDirectory removes everything inside path, but not path itself.
func emptyDirectory(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return errors.New("The volume directory is not readable.")
	}
	for _, entry := range entries {
		entryPath := filepath.Join(path, entry.Name())
		if entry.IsDir() {
			err = os.RemoveAll(entryPath)
		} else {
			err = os.Remove(entryPath)
		}
		if err != nil {
			return errors.New("The volume could not be emptied.")
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// volume.backup.v1

type backup struct {
	mu sync.Mutex
	// changed is closed and replaced when URLs arrive or the backup aborts.
	changed chan struct{}
	// identity is what the backup reads; a repeated ID must name the same
	// source.
	identity     string
	state        passState
	usedBytes    uint64
	partSize     uint64
	nextPart     uint32
	urls         map[uint32]string
	parts        []*controlv1.VolumeBackupPart
	bytesDone    uint64
	archiveBytes uint64
	sha256       string
	err          string
	abort        bool
	finishedAt   time.Time
}

// backupRunner runs the backup in the background and returns the size and
// the SHA-256 of the archive.
type backupRunner func(*backup) (uint64, string, error)

func (b *backup) notify() {
	close(b.changed)
	b.changed = make(chan struct{})
}

func (b *backup) finished() (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.finishedAt, !b.finishedAt.IsZero()
}

func validateBackup(request *controlv1.VolumeBackupRequest) error {
	if !validID(request.GetBackupId()) {
		return errors.New("The backup ID is invalid.")
	}
	if !volumes.ValidVolumeName(request.GetVolumeName()) {
		return errors.New("The volume name is invalid.")
	}
	if request.GetStopContainer() != "" && (!protocol.ValidContainerName(request.GetStopContainer()) ||
		request.GetStopTimeoutSeconds() < 1 || request.GetStopTimeoutSeconds() > 600) {
		return errors.New("The container to stop is invalid.")
	}
	if !validPartURLs(request.GetPartUrls()) {
		return errors.New("A part URL is invalid.")
	}
	return nil
}

func validPartURLs(partURLs []*controlv1.VolumeBackupPartUrl) bool {
	return len(partURLs) <= maxURLsPerRequest && !slices.ContainsFunc(partURLs, func(part *controlv1.VolumeBackupPartUrl) bool {
		return part.GetPartNumber() < 1 || part.GetPartNumber() > maxParts || !validURL(part.GetUrl())
	})
}

func (b *backup) addURLs(partURLs []*controlv1.VolumeBackupPartUrl) {
	for _, part := range partURLs {
		// Parts that are uploaded need no URL any more.
		if part.GetPartNumber() >= max(b.nextPart, 1) {
			b.urls[part.GetPartNumber()] = part.GetUrl()
		}
	}
}

func (b *backup) snapshot() *controlv1.VolumeBackupResult {
	result := &controlv1.VolumeBackupResult{
		State:         b.state.String(),
		UsedBytes:     b.usedBytes,
		PartSizeBytes: b.partSize,
		BytesDone:     b.bytesDone,
		ArchiveBytes:  b.archiveBytes,
		Sha256:        b.sha256,
		Error:         b.err,
	}
	if b.state == passRunning {
		result.NextPartNumber = b.nextPart
	}
	for _, part := range b.parts {
		result.Parts = append(result.Parts, &controlv1.VolumeBackupPart{
			PartNumber: part.GetPartNumber(),
			Etag:       part.GetEtag(),
			SizeBytes:  part.GetSizeBytes(),
		})
	}
	return result
}

// partSize is the part size for a volume: the used size in plannedParts
// parts, rounded up to a MiB, within the S3 limits.
func partSize(usedBytes uint64) uint64 {
	perPart := usedBytes/plannedParts + boolToU64(usedBytes%plannedParts != 0)
	mibs := perPart/mib + boolToU64(perPart%mib != 0)
	return min(max(saturatingMul(mibs, mib), partSizeMin), partSizeMax)
}

func boolToU64(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func (u *unit) backupVolume(request *controlv1.VolumeBackupRequest) (*controlv1.VolumeBackupResult, error) {
	if err := validateBackup(request); err != nil {
		return nil, err
	}
	podman := u.node.Podman
	volumeName := request.GetVolumeName()
	container := request.GetStopContainer()
	stopTimeout := request.GetStopTimeoutSeconds()
	return u.startOrPollBackup(request.GetBackupId(), fmt.Sprintf("volume %s %s", volumeName, container),
		request.GetPartUrls(), request.GetAbort(), func() (backupRunner, error) {
			mount, err := volumes.Mountpoint(podman, volumeName)
			if err != nil {
				return nil, err
			}
			return func(b *backup) (uint64, string, error) {
				return u.runBackup(mount, container, stopTimeout, b)
			}, nil
		})
}

// startOrPollBackup adds part URLs to the backup backupID and returns its
// state. The first call runs prepare, which fails the call or returns the
// runner that the backup goroutine runs.
func (u *unit) startOrPollBackup(backupID, identity string, partURLs []*controlv1.VolumeBackupPartUrl, abort bool, prepare func() (backupRunner, error)) (*controlv1.VolumeBackupResult, error) {
	u.backups.Lock()
	existing := u.backups.m[backupID]
	u.backups.Unlock()
	if existing != nil {
		existing.mu.Lock()
		defer existing.mu.Unlock()
		if existing.identity != identity {
			return nil, errors.New("The backup ID is already used for another backup.")
		}
		existing.addURLs(partURLs)
		if abort && existing.state == passRunning {
			existing.abort = true
		}
		existing.notify()
		return existing.snapshot(), nil
	}
	if abort {
		return &controlv1.VolumeBackupResult{State: passFailed.String(), Error: "The backup is not running."}, nil
	}

	runner, err := prepare()
	if err != nil {
		return nil, err
	}
	b := &backup{
		changed:  make(chan struct{}),
		identity: identity,
		state:    passRunning,
		nextPart: 1,
		urls:     make(map[uint32]string),
	}
	b.addURLs(partURLs)
	snapshot := b.snapshot()
	u.backups.Lock()
	pruneFinished(u.backups.m, (*backup).finished, backupRetention, backupMaxEntries)
	u.backups.m[backupID] = b
	u.backups.Unlock()
	go func() {
		archiveBytes, sum, err := runner(b)
		b.mu.Lock()
		defer b.mu.Unlock()
		if err == nil {
			b.state = passSucceeded
			b.archiveBytes = archiveBytes
			b.sha256 = sum
		} else {
			b.state = passFailed
			b.err = truncate(err.Error())
			slog.Warn("a backup failed", "backup_id", backupID, "error", b.err)
		}
		clear(b.urls)
		b.finishedAt = time.Now()
		b.notify()
	}()
	return snapshot, nil
}

func (u *unit) runBackup(mount, container string, stopTimeout uint32, b *backup) (uint64, string, error) {
	used := usedBytes(mount)
	size := partSize(used)
	b.mu.Lock()
	b.usedBytes = used
	b.partSize = size
	b.mu.Unlock()
	// The converger of the desired set must not start the container while
	// the backup reads its volume.
	if hold := u.node.Ports.HoldConvergence; container != "" && hold != nil {
		defer hold(container)()
	}
	podman := u.node.Podman
	stopped := false
	var stopErr error
	if container != "" {
		stopped, stopErr = stopIfRunning(podman, container, stopTimeout)
	}
	var archiveBytes uint64
	var sum string
	err := stopErr
	if err == nil {
		// GNU tar exits with 1 when a file changed while it was read. The
		// archive is still valid: the backup of a running container is
		// crash-consistent.
		archive := exec.Command("tar", slices.Concat(tarFlags, []string{"-cf", "-", "-C", mount, "."})...)
		archiveBytes, sum, err = uploadCompressed(archive, "tar", []int{0, 1}, func(uint32) uint64 { return size }, b)
	}
	if stopped {
		if startErr := startContainer(podman, container); startErr != nil {
			if err == nil {
				err = startErr
			} else {
				err = fmt.Errorf("%s %s", err, startErr)
			}
		}
	}
	return archiveBytes, sum, err
}

// stopIfRunning stops the container when it runs and reports whether it
// was stopped.
func stopIfRunning(podman, name string, timeout uint32) (bool, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, "container", "inspect", "--format", "{{.State.Running}}", name), podmanTimeout)
	if err != nil {
		return false, errors.New("Podman could not inspect the container.")
	}
	// A container that does not exist does not run.
	if !output.Success || host.TrimmedLossy(output.Stdout) != "true" {
		return false, nil
	}
	output, err = host.OutputWithTimeout(exec.Command(podman, "stop", "--time", fmt.Sprint(timeout), name),
		podmanTimeout+time.Duration(timeout)*time.Second)
	if err != nil {
		return false, errors.New("Podman could not stop the container.")
	}
	if !output.Success {
		return false, fmt.Errorf("The container could not be stopped: %s", truncate(host.TrimmedLossy(output.Stderr)))
	}
	slog.Info("stopped the container for a volume backup", "container", name)
	return true, nil
}

func startContainer(podman, name string) error {
	output, err := host.OutputWithTimeout(exec.Command(podman, "start", name), podmanTimeout)
	if err != nil {
		return errors.New("Podman could not start the container again.")
	}
	if !output.Success {
		return fmt.Errorf("The container could not be started again: %s", truncate(host.TrimmedLossy(output.Stderr)))
	}
	slog.Info("started the container after a volume backup", "container", name)
	return nil
}

// readPart reads up to size bytes; fewer only at the end of the stream.
func readPart(reader io.Reader, size uint64) ([]byte, error) {
	buffer, err := io.ReadAll(io.LimitReader(reader, int64(min(size, 1<<62))))
	if err != nil {
		return nil, errors.New("The archive could not be read.")
	}
	return buffer, nil
}

// uploadCompressed streams the stdout of source through `zstd` as parts of
// partSize(partNumber) bytes and returns the size and the SHA-256 of the
// archive. program names the source in errors.
func uploadCompressed(source *exec.Cmd, program string, acceptedExitCodes []int, partSize func(uint32) uint64, b *backup) (uint64, string, error) {
	client := newHTTPClient()
	defer client.CloseIdleConnections()
	pipeOut, pipeIn, err := os.Pipe()
	if err != nil {
		return 0, "", fmt.Errorf("%s could not be started.", program)
	}
	var sourceErrors, zstdErrors bytes.Buffer
	source.Stdout = pipeIn
	source.Stderr = &sourceErrors
	err = source.Start()
	pipeIn.Close()
	if err != nil {
		pipeOut.Close()
		return 0, "", spawnError(err, program)
	}
	zstd := exec.Command("zstd", "-q", "-3", "-T0", "-c")
	zstd.Stdin = pipeOut
	zstd.Stderr = &zstdErrors
	archive, err := zstd.StdoutPipe()
	if err == nil {
		err = zstd.Start()
	}
	pipeOut.Close()
	if err != nil {
		_ = source.Process.Kill()
		_ = source.Wait()
		return 0, "", spawnError(err, "zstd")
	}

	hasher := sha256.New()
	var total uint64
	uploaded := func() error {
		for partNumber := uint32(1); partNumber <= maxParts; partNumber++ {
			size := partSize(partNumber)
			buffer, err := readPart(archive, size)
			if err != nil {
				return err
			}
			if len(buffer) == 0 {
				if partNumber == 1 {
					return errors.New("The archive is empty.")
				}
				return nil
			}
			last := uint64(len(buffer)) < size
			hasher.Write(buffer)
			etag, err := uploadPart(client, b, partNumber, buffer)
			if err != nil {
				return err
			}
			total += uint64(len(buffer))
			b.mu.Lock()
			b.parts = append(b.parts, &controlv1.VolumeBackupPart{PartNumber: partNumber, Etag: etag, SizeBytes: uint64(len(buffer))})
			b.bytesDone = total
			b.nextPart = partNumber + 1
			for number := range b.urls {
				if number <= partNumber {
					delete(b.urls, number)
				}
			}
			b.mu.Unlock()
			if last {
				return nil
			}
		}
		// The stream goes on after the last part S3 allows.
		rest, err := readPart(archive, 1)
		if err != nil {
			return err
		}
		if len(rest) > 0 {
			return fmt.Errorf("The archive needs more than %d parts.", maxParts)
		}
		return nil
	}()
	archive.Close()
	if uploaded != nil {
		_ = source.Process.Kill()
		_ = zstd.Process.Kill()
	}
	_ = source.Wait()
	_ = zstd.Wait()
	if uploaded != nil {
		return 0, "", uploaded
	}
	if code, ok := exitCode(source); !ok || !slices.Contains(acceptedExitCodes, code) {
		return 0, "", fmt.Errorf("%s failed: %s", program, drained(&sourceErrors))
	}
	if !succeeded(zstd) {
		return 0, "", fmt.Errorf("zstd failed: %s", drained(&zstdErrors))
	}
	return total, hexSum(hasher), nil
}

func hexSum(hasher hash.Hash) string { return hex.EncodeToString(hasher.Sum(nil)) }

func waitForURL(b *backup, partNumber uint32) (string, error) {
	deadline := time.Now().Add(urlWait)
	b.mu.Lock()
	for {
		if b.abort {
			b.mu.Unlock()
			return "", errors.New("The backup was stopped.")
		}
		if url, ok := b.urls[partNumber]; ok {
			delete(b.urls, partNumber)
			b.mu.Unlock()
			return url, nil
		}
		now := time.Now()
		if !now.Before(deadline) {
			b.mu.Unlock()
			return "", fmt.Errorf("Coolify sent no upload URL for part %d in time.", partNumber)
		}
		changed := b.changed
		b.mu.Unlock()
		timer := time.NewTimer(deadline.Sub(now))
		select {
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
		b.mu.Lock()
	}
}

// validETag is a header value that Rust's HeaderValue::to_str accepts:
// visible ASCII and tabs.
func validETag(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

// uploadPart uploads one part and returns its ETag. A failed attempt waits
// for a new URL, because Coolify signs new URLs on every poll.
func uploadPart(client *http.Client, b *backup, partNumber uint32, buffer []byte) (string, error) {
	var lastError error
	for attempt := 1; attempt <= partAttempts; attempt++ {
		url, err := waitForURL(b, partNumber)
		if err != nil {
			return "", err
		}
		etag, err := putPart(client, url, partNumber, buffer)
		if err == nil {
			return etag, nil
		}
		lastError = err
		if attempt < partAttempts {
			time.Sleep(time.Duration(2*attempt) * time.Second)
		}
	}
	return "", lastError
}

func putPart(client *http.Client, url string, partNumber uint32, buffer []byte) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), partTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(buffer))
	if err != nil {
		return "", httpError(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", httpError(err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return "", rejected(response, fmt.Sprintf("part %d", partNumber))
	}
	values := response.Header.Values("ETag")
	if len(values) == 0 || !validETag(values[0]) {
		return "", fmt.Errorf("The S3 storage returned no ETag for part %d.", partNumber)
	}
	return values[0], nil
}

// ---------------------------------------------------------------------------
// volume.restore.v1 and volume.import.v1

type restore struct {
	mu sync.Mutex
	// identity is what the restore writes; a repeated ID must name the same
	// target.
	identity   string
	state      passState
	bytesTotal uint64
	bytesDone  uint64
	err        string
	finishedAt time.Time
	// A failure was returned to Coolify; the next request starts again.
	failureReported bool
}

type restoreRunner func(*restore) error

func (r *restore) finished() (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finishedAt, !r.finishedAt.IsZero()
}

func (r *restore) setBytesTotal(total uint64) {
	r.mu.Lock()
	r.bytesTotal = total
	r.mu.Unlock()
}

func (r *restore) setBytesDone(done uint64) {
	r.mu.Lock()
	r.bytesDone = done
	r.mu.Unlock()
}

func validateVolumeRestore(request *controlv1.VolumeRestoreRequest) error {
	if !validID(request.GetRestoreId()) {
		return errors.New("The restore ID is invalid.")
	}
	if !volumes.ValidVolumeName(request.GetVolumeName()) {
		return errors.New("The volume name is invalid.")
	}
	switch request.GetStep() {
	case "download":
		if !validURL(request.GetUrl()) {
			return errors.New("The download URL is invalid.")
		}
		if !validSHA256Hex(request.GetSha256()) {
			return errors.New("The checksum is invalid.")
		}
		return nil
	case "switch":
		if !volumes.ValidVolumeName(request.GetTargetVolumeName()) || request.GetTargetVolumeName() == request.GetVolumeName() {
			return errors.New("The target volume name is invalid.")
		}
		return nil
	default:
		return errors.New("The restore step is invalid.")
	}
}

// validateVolumeImport validates a `volume.import.v1` request: the step
// "download" from one source, a URL or a Flux transfer.
func validateVolumeImport(request *controlv1.VolumeRestoreRequest) error {
	_, _, err := volumeImportPlan(request)
	return err
}

func volumeImportPlan(request *controlv1.VolumeRestoreRequest) (archiveSource, compression, error) {
	if !validID(request.GetRestoreId()) {
		return archiveSource{}, 0, errors.New("The import ID is invalid.")
	}
	if !volumes.ValidVolumeName(request.GetVolumeName()) {
		return archiveSource{}, 0, errors.New("The volume name is invalid.")
	}
	if (request.GetStep() != "" && request.GetStep() != "download") || request.GetTargetVolumeName() != "" {
		return archiveSource{}, 0, errors.New("An import has only the download step.")
	}
	if !validSHA256Hex(request.GetSha256()) {
		return archiveSource{}, 0, errors.New("The checksum is invalid.")
	}
	c, ok := parseCompression(request.GetCompression())
	if !ok {
		return archiveSource{}, 0, errors.New("The compression is not supported.")
	}
	location, transferID := request.GetUrl(), request.GetTransferId()
	switch {
	case location != "" && transferID == "":
		if !validURL(location) {
			return archiveSource{}, 0, errors.New("The download URL is invalid.")
		}
		return archiveSource{url: location}, c, nil
	case location == "" && transferID != "":
		if !validID(transferID) {
			return archiveSource{}, 0, errors.New("The transfer ID is invalid.")
		}
		return archiveSource{transferID: transferID}, c, nil
	}
	return archiveSource{}, 0, errors.New("An import needs a download URL or a transfer, not both.")
}

// snapshot is the state of the restore. The caller holds r.mu.
func (r *restore) snapshot() *controlv1.VolumeRestoreResult {
	if r.state == passFailed {
		r.failureReported = true
	}
	return &controlv1.VolumeRestoreResult{
		State:      r.state.String(),
		BytesTotal: r.bytesTotal,
		BytesDone:  r.bytesDone,
		Error:      r.err,
	}
}

func (u *unit) restoreVolume(request *controlv1.VolumeRestoreRequest) (*controlv1.VolumeRestoreResult, error) {
	if err := validateVolumeRestore(request); err != nil {
		return nil, err
	}
	podman := u.node.Podman
	if request.GetStep() == "switch" {
		if err := switchVolumes(podman, request); err != nil {
			return nil, err
		}
		return &controlv1.VolumeRestoreResult{State: passSucceeded.String()}, nil
	}
	return u.unpackVolume(request, archiveSource{url: request.GetUrl()}, compressionZstd)
}

// importVolume runs `volume.import.v1`.
func (u *unit) importVolume(request *controlv1.VolumeRestoreRequest) (*controlv1.VolumeRestoreResult, error) {
	source, c, err := volumeImportPlan(request)
	if err != nil {
		return nil, err
	}
	return u.unpackVolume(request, source, c)
}

// unpackVolume downloads an archive into the emptied volume in the
// background, and returns the state of the download.
func (u *unit) unpackVolume(request *controlv1.VolumeRestoreRequest, source archiveSource, c compression) (*controlv1.VolumeRestoreResult, error) {
	podman := u.node.Podman
	volumeName := request.GetVolumeName()
	sum := request.GetSha256()
	archiveBytes := request.GetArchiveBytes()
	return u.startOrPollRestore(request.GetRestoreId(), fmt.Sprintf("volume %s %s %s", volumeName, sum, c), archiveBytes,
		func() (restoreRunner, error) {
			// The download empties the volume, so it never writes into live data.
			users, err := volumes.ContainersUsing(podman, volumeName, true)
			if err != nil {
				return nil, err
			}
			if len(users) > 0 {
				return nil, fmt.Errorf("The volume is used by the container %s.", strings.Join(users, ", "))
			}
			if err := volumes.EnsureVolumes(podman, []string{volumeName}); err != nil {
				return nil, err
			}
			mount, err := volumes.Mountpoint(podman, volumeName)
			if err != nil {
				return nil, err
			}
			return func(r *restore) error {
				err := download(mount, source, c, sum, archiveBytes, r)
				if err != nil {
					_ = emptyDirectory(mount)
				}
				return err
			}, nil
		})
}

// startOrPollRestore returns the state of the restore restoreID. The first
// call, and the first call after a reported failure, runs prepare and then
// its runner in the background.
func (u *unit) startOrPollRestore(restoreID, identity string, archiveBytes uint64, prepare func() (restoreRunner, error)) (*controlv1.VolumeRestoreResult, error) {
	u.restores.Lock()
	pruneFinished(u.restores.m, (*restore).finished, backupRetention, backupMaxEntries)
	if existing := u.restores.m[restoreID]; existing != nil {
		existing.mu.Lock()
		if existing.identity != identity {
			existing.mu.Unlock()
			u.restores.Unlock()
			return nil, errors.New("The restore ID is already used for another restore.")
		}
		if !(existing.state == passFailed && existing.failureReported) {
			snapshot := existing.snapshot()
			existing.mu.Unlock()
			u.restores.Unlock()
			return snapshot, nil
		}
		existing.mu.Unlock()
	}
	runner, err := prepare()
	if err != nil {
		u.restores.Unlock()
		return nil, err
	}
	r := &restore{identity: identity, state: passRunning, bytesTotal: archiveBytes}
	u.restores.m[restoreID] = r
	u.restores.Unlock()

	r.mu.Lock()
	snapshot := r.snapshot()
	r.mu.Unlock()
	go func() {
		err := runner(r)
		if err != nil {
			slog.Warn("a restore failed", "restore_id", restoreID, "error", err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if err == nil {
			r.state = passSucceeded
		} else {
			r.state = passFailed
			r.err = truncate(err.Error())
		}
		r.finishedAt = time.Now()
	}()
	return snapshot, nil
}

// getArchive starts the download of location and reports its length to r.
func getArchive(client *http.Client, location string, r *restore) (*http.Response, error) {
	request, err := http.NewRequest(http.MethodGet, location, nil)
	if err != nil {
		return nil, httpError(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, httpError(err)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		defer response.Body.Close()
		return nil, rejected(response, "the download")
	}
	if response.ContentLength >= 0 {
		r.setBytesTotal(uint64(response.ContentLength))
	}
	return response, nil
}

// copyChunks reads body in chunks and gives each to write.
func copyChunks(body io.Reader, write func([]byte) error) error {
	buffer := make([]byte, 64*1024)
	for {
		read, err := body.Read(buffer)
		if read > 0 {
			if err := write(buffer[:read]); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return httpError(err)
		}
	}
}

// download downloads the archive into the empty volume through the
// decompressor of c and `tar -x`, and checks its size and SHA-256 at the end.
func download(mount string, source archiveSource, c compression, sum string, archiveBytes uint64, r *restore) error {
	if err := emptyDirectory(mount); err != nil {
		return err
	}
	var decompressErrors, tarErrors bytes.Buffer
	tar := exec.Command("tar", slices.Concat(tarFlags, []string{"-xf", "-", "-C", mount})...)
	tar.Stderr = &tarErrors
	var decompress *exec.Cmd
	var program string
	switch c {
	case compressionGzip:
		decompress, program = exec.Command("gzip", "-d", "-c"), "gzip"
	case compressionZstd:
		decompress, program = exec.Command("zstd", "-d", "-q", "-c"), "zstd"
	}
	var input io.WriteCloser
	if decompress == nil {
		pipe, err := tar.StdinPipe()
		if err != nil {
			return errors.New("tar could not be started.")
		}
		input = pipe
		if err := tar.Start(); err != nil {
			return spawnError(err, "tar")
		}
	} else {
		decompress.Stderr = &decompressErrors
		pipe, err := decompress.StdinPipe()
		if err != nil {
			return fmt.Errorf("%s could not be started.", program)
		}
		input = pipe
		pipeOut, pipeIn, err := os.Pipe()
		if err != nil {
			return fmt.Errorf("%s could not be started.", program)
		}
		decompress.Stdout = pipeIn
		err = decompress.Start()
		pipeIn.Close()
		if err != nil {
			pipeOut.Close()
			return spawnError(err, program)
		}
		tar.Stdin = pipeOut
		err = tar.Start()
		pipeOut.Close()
		if err != nil {
			_ = decompress.Process.Kill()
			_ = decompress.Wait()
			return spawnError(err, "tar")
		}
	}

	hasher := sha256.New()
	var done uint64
	write := func(chunk []byte) error {
		hasher.Write(chunk)
		if _, err := input.Write(chunk); err != nil {
			return errors.New("The archive could not be unpacked.")
		}
		done += uint64(len(chunk))
		r.setBytesDone(done)
		return nil
	}
	downloaded := func() error {
		if source.transferID != "" {
			return fluxDownload(source.transferID, write)
		}
		client := newHTTPClient()
		defer client.CloseIdleConnections()
		response, err := getArchive(client, source.url, r)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		return copyChunks(response.Body, write)
	}()
	input.Close()
	if downloaded != nil {
		if decompress != nil {
			_ = decompress.Process.Kill()
		}
		_ = tar.Process.Kill()
	}
	if decompress != nil {
		_ = decompress.Wait()
	}
	_ = tar.Wait()
	if downloaded != nil {
		return downloaded
	}
	if archiveBytes > 0 && done != archiveBytes {
		return fmt.Errorf("The archive has %d bytes, but the backup recorded %d.", done, archiveBytes)
	}
	if hexSum(hasher) != sum {
		return errors.New("The checksum of the archive does not match the backup.")
	}
	if decompress != nil && !succeeded(decompress) {
		return fmt.Errorf("%s failed: %s", program, drained(&decompressErrors))
	}
	if !succeeded(tar) {
		return fmt.Errorf("tar failed: %s", drained(&tarErrors))
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// switchVolumes exchanges the data directories of two volumes on the same
// file system, so the target volume gets the restored data and the volume
// the old data. Each step can run again after a crash: the marker file in
// the target volume records that the target has the restored data.
func switchVolumes(podman string, request *controlv1.VolumeRestoreRequest) error {
	for _, name := range []string{request.GetVolumeName(), request.GetTargetVolumeName()} {
		users, err := volumes.ContainersUsing(podman, name, false)
		if err != nil {
			return err
		}
		if len(users) > 0 {
			return fmt.Errorf("The volume %s is used by the running container %s.", name, strings.Join(users, ", "))
		}
	}
	source, err := volumes.Mountpoint(podman, request.GetVolumeName())
	if err != nil {
		return err
	}
	target, err := volumes.Mountpoint(podman, request.GetTargetVolumeName())
	if err != nil {
		return err
	}
	cleanTarget := filepath.Clean(target)
	if filepath.Base(cleanTarget) != "_data" {
		return errors.New("The target volume has an unexpected mountpoint.")
	}
	targetVolume := filepath.Dir(cleanTarget)
	marker := filepath.Join(targetVolume, "restored-"+request.GetRestoreId())
	parked := filepath.Join(targetVolume, "_data.restore-"+request.GetRestoreId())
	rename := func(from, to string) error {
		if os.Rename(from, to) != nil {
			return errors.New("The volume data could not be switched.")
		}
		return nil
	}

	if !exists(marker) {
		if !exists(parked) {
			if !exists(source) {
				return errors.New("The restored volume has no data.")
			}
			if err := rename(target, parked); err != nil {
				return err
			}
		}
		if !exists(target) {
			if err := rename(source, target); err != nil {
				return err
			}
		}
		file, err := os.Create(marker)
		if err == nil {
			err = file.Sync()
			file.Close()
		}
		if err != nil {
			return errors.New("The volume switch could not be recorded.")
		}
	}
	if exists(parked) {
		if exists(source) {
			return errors.New("The restored volume still has data.")
		}
		return rename(parked, source)
	}
	return nil
}
