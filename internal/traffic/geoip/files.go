package geoip

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	// metaFile records which file is live, where it came from, and its HTTP
	// validators, so the next start reuses the file with no download.
	metaFile = "geoip.meta.json"
	// metaTmpFile is written first, then renamed over metaFile.
	metaTmpFile = "geoip.meta.json.tmp"
	// downloadFile is where a download body is spooled before it is unpacked.
	downloadFile = "geoip-download.tmp"
	// maxDecompressedBytes bounds the unpacked database: maxDownloadBytes
	// bounds only the compressed body, and a few KiB can inflate to gigabytes.
	maxDecompressedBytes = 256 << 20
)

// savedMeta is the on-disk form of meta. Field order and names match the
// Rust serde struct; Source is redacted so no license key reaches disk.
type savedMeta struct {
	File         string  `json:"file"`
	Source       string  `json:"source"`
	Etag         *string `json:"etag"`
	LastModified *string `json:"last_modified"`
}

func loadMeta(dbDir string) (savedMeta, error) {
	var saved savedMeta
	data, err := os.ReadFile(filepath.Join(dbDir, metaFile))
	if err != nil {
		return saved, fmt.Errorf("no meta: %w", err)
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return saved, fmt.Errorf("bad meta: %w", err)
	}
	return saved, nil
}

// saveMeta is a best-effort write of the sidecar for the live database. A
// failure only costs the next start a download.
func saveMeta(dbDir string, m *meta) {
	saved := savedMeta{
		File:         filepath.Base(m.path),
		Source:       RedactURL(m.sourceURL),
		Etag:         m.etag,
		LastModified: m.lastModified,
	}
	// serde_json's compact form: no HTML escaping, no trailing newline.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(saved)
	tmp := filepath.Join(dbDir, metaTmpFile)
	if err == nil {
		err = os.WriteFile(tmp, bytes.TrimSuffix(buf.Bytes(), []byte("\n")), 0o666)
	}
	if err == nil {
		// Rename, so a crash never leaves a half-written sidecar.
		err = os.Rename(tmp, filepath.Join(dbDir, metaFile))
	}
	if err != nil {
		slog.Debug("geoip meta not saved", "dir", dbDir, "error", err)
	}
}

// removePartialFiles removes the temporary files an interrupted refresh
// leaves. Callers must hold no refresh in progress in dbDir.
func removePartialFiles(dbDir string) {
	for _, name := range []string{downloadFile, metaTmpFile} {
		path := filepath.Join(dbDir, name)
		// Unlink, not os.Remove: a directory in the way must stay and fail
		// the next write as a local error.
		switch err := syscall.Unlink(path); {
		case err == nil:
			slog.Debug("geoip partial file removed", "path", path)
		case errors.Is(err, fs.ErrNotExist):
		default:
			slog.Debug("geoip partial file not removed", "path", path, "error", err)
		}
	}
}

// isDBName is true for the file names writeFresh makes.
func isDBName(name string) bool {
	return strings.HasPrefix(name, "geoip-") && strings.HasSuffix(name, ".mmdb") && !strings.ContainsAny(name, `/\`)
}

// install unpacks the spooled body into a brand-new file under dbDir and
// maps it. It never touches an existing database file, and removes body.
func install(body string, archive Archive, dbDir string) (*maxminddb.Reader, string, error) {
	defer func() { _ = syscall.Unlink(body) }()
	file, err := os.Open(body)
	if err != nil {
		return nil, "", ioError(err)
	}
	defer file.Close()
	path, err := writeFresh(dbDir, func(out *os.File) error { return extractMMDB(file, archive, out) })
	if err != nil {
		return nil, "", err
	}
	reader, err := mapDatabase(path)
	if err != nil {
		_ = syscall.Unlink(path)
		return nil, "", err
	}
	return reader, path, nil
}

// writeFresh creates a path under dbDir that never existed and lets fill
// write the database into it. A failed fill removes the partial file. A
// fresh name per download is what keeps a mapped file from being rewritten.
func writeFresh(dbDir string, fill func(*os.File) error) (string, error) {
	stamp := time.Now().UnixNano()
	for attempt := range 16 {
		name := fmt.Sprintf("geoip-%d.mmdb", stamp)
		if attempt > 0 {
			name = fmt.Sprintf("geoip-%d-%d.mmdb", stamp, attempt)
		}
		path := filepath.Join(dbDir, name)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", ioError(err)
		}
		err = fill(file)
		if err == nil {
			if syncErr := file.Sync(); syncErr != nil {
				err = ioError(syncErr)
			}
		}
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = ioError(closeErr)
		}
		if err != nil {
			_ = syscall.Unlink(path)
			return "", err
		}
		return path, nil
	}
	return "", &Error{Kind: KindGeoIP, Msg: "could not allocate a fresh database filename in " + dbDir}
}

// pruneOld is a best-effort removal of every geoip-*.mmdb in dbDir except
// keep. Call it only after keep is mapped and published.
func pruneOld(dbDir, keep string) {
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		slog.Debug("geoip prune skipped", "dir", dbDir, "error", err)
		return
	}
	keep = filepath.Clean(keep)
	for _, entry := range entries {
		path := filepath.Join(dbDir, entry.Name())
		if path == keep || !isDBName(entry.Name()) {
			continue
		}
		if err := syscall.Unlink(path); err != nil {
			slog.Debug("geoip prune failed", "path", path, "error", err)
		}
	}
}

// extractMMDB unpacks a downloaded body into out as raw .mmdb bytes,
// streaming so neither side is held in memory.
func extractMMDB(body io.Reader, archive Archive, out io.Writer) error {
	br := bufio.NewReader(body)
	head, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return &Error{Kind: KindDecompress, Msg: "read body: " + err.Error(), Err: err}
	}
	switch reconcileArchive(archive, head) {
	case Raw:
		return copyBounded(br, out, "raw database")
	case Gz:
		zr, err := gzipReader(br, "gunzip")
		if err != nil {
			return err
		}
		return copyBounded(zr, out, "gunzip")
	default:
		zr, err := gzipReader(br, "tar entry")
		if err != nil {
			return err
		}
		tr := tar.NewReader(zr)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return &Error{Kind: KindDecompress, Msg: "no .mmdb member in tar.gz"}
			}
			if err != nil {
				return &Error{Kind: KindDecompress, Msg: "tar entry: " + err.Error(), Err: err}
			}
			if hasMMDBExtension(hdr.Name) {
				return copyBounded(tr, out, "tar member")
			}
		}
	}
}

// gzipReader decodes the first gzip member only, as Rust's GzDecoder does.
func gzipReader(r io.Reader, what string) (io.Reader, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, &Error{Kind: KindDecompress, Msg: what + ": " + err.Error(), Err: err}
	}
	zr.Multistream(false)
	return zr, nil
}

// hasMMDBExtension follows Rust's Path::extension: the text after the last
// dot of the final component, where a leading dot starts no extension.
func hasMMDBExtension(name string) bool {
	base := strings.TrimRight(name, "/")
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if base == ".." {
		return false
	}
	dot := strings.LastIndexByte(base, '.')
	return dot > 0 && strings.EqualFold(base[dot+1:], "mmdb")
}

// reconcileArchive checks URL-derived packaging against the body's gzip
// magic number, so a bare .mmdb served from a .gz URL (or the reverse) still
// works. TarGz versus Gz stays URL-driven.
func reconcileArchive(archive Archive, head []byte) Archive {
	gzipped := len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b
	switch {
	case archive != Raw && !gzipped:
		return Raw
	case archive == Raw && gzipped:
		return Gz
	default:
		return archive
	}
}

// copyBounded copies r to EOF into out and refuses anything past
// maxDecompressedBytes. It reads one byte past the limit, so an over-long
// payload fails instead of handing a truncated database to the parser. A
// failed write is a local I/O error, not a bad body.
func copyBounded(r io.Reader, out io.Writer, what string) error {
	r = io.LimitReader(r, maxDecompressedBytes+1)
	buf := make([]byte, 64<<10)
	var copied int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				return ioError(werr)
			}
			copied += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return &Error{Kind: KindDecompress, Msg: what + ": " + err.Error(), Err: err}
		}
	}
	if copied > maxDecompressedBytes {
		return &Error{Kind: KindDecompress, Msg: fmt.Sprintf("%s: decompressed size exceeds %d bytes", what, maxDecompressedBytes)}
	}
	return nil
}
