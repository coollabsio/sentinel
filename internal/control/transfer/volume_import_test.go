package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func volumeImportRequest() *controlv1.VolumeRestoreRequest {
	return &controlv1.VolumeRestoreRequest{
		RestoreId:    "move-1",
		Step:         "download",
		VolumeName:   "coolify-vol-data",
		Sha256:       strings.Repeat("a", 64),
		ArchiveBytes: 10,
		TransferId:   "transfer-1",
		Compression:  "gzip",
	}
}

func TestVolumeImportAcceptsOneSourceAndFixedCompressions(t *testing.T) {
	if err := validateVolumeImport(volumeImportRequest()); err != nil {
		t.Fatal(err)
	}
	fromURL := volumeImportRequest()
	fromURL.Url, fromURL.TransferId, fromURL.Compression, fromURL.Step = "https://s3.example/volume", "", "", ""
	if err := validateVolumeImport(fromURL); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*controlv1.VolumeRestoreRequest){
		"both sources":  func(r *controlv1.VolumeRestoreRequest) { r.Url = "https://s3.example/volume" },
		"no source":     func(r *controlv1.VolumeRestoreRequest) { r.TransferId = "" },
		"transfer":      func(r *controlv1.VolumeRestoreRequest) { r.TransferId = "../x" },
		"compression":   func(r *controlv1.VolumeRestoreRequest) { r.Compression = "bzip2" },
		"step":          func(r *controlv1.VolumeRestoreRequest) { r.Step = "switch" },
		"target volume": func(r *controlv1.VolumeRestoreRequest) { r.TargetVolumeName = "coolify-vol-other" },
		"volume":        func(r *controlv1.VolumeRestoreRequest) { r.VolumeName = "../etc" },
		"checksum":      func(r *controlv1.VolumeRestoreRequest) { r.Sha256 = "x" },
	} {
		request := volumeImportRequest()
		change(request)
		if validateVolumeImport(request) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVolumeImportUnpacksAnUncompressedAndAGzipTar(t *testing.T) {
	source := t.TempDir()
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "nested/data.txt"), []byte("v4 data"), 0o644); err != nil {
		t.Fatal(err)
	}
	archive, err := exec.Command("tar", "-cf", "-", "-C", source, ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	gzip := exec.Command("gzip", "-c")
	gzip.Stdin = bytes.NewReader(archive)
	gzipped, err := gzip.Output()
	if err != nil {
		t.Fatal(err)
	}
	serve := func(body []byte) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		}))
		t.Cleanup(server.Close)
		return server.URL + "/volume"
	}

	for _, test := range []struct {
		body []byte
		c    compression
	}{{archive, compressionNone}, {gzipped, compressionGzip}} {
		mount := t.TempDir()
		if err := os.WriteFile(filepath.Join(mount, "stale"), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(test.body)
		err := download(mount, archiveSource{url: serve(test.body)}, test.c, hex.EncodeToString(sum[:]), uint64(len(test.body)), &restore{})
		if err != nil {
			t.Fatalf("%s: %v", test.c, err)
		}
		data, err := os.ReadFile(filepath.Join(mount, "nested/data.txt"))
		if err != nil || string(data) != "v4 data" {
			t.Fatalf("%s: %q %v", test.c, data, err)
		}
		if exists(filepath.Join(mount, "stale")) {
			t.Fatalf("%s: the old data stayed", test.c)
		}
	}

	err = download(t.TempDir(), archiveSource{url: serve([]byte("not a tar"))}, compressionNone, strings.Repeat("0", 64), 0, &restore{})
	if err == nil || !(strings.Contains(err.Error(), "checksum") || strings.Contains(err.Error(), "tar")) {
		t.Fatalf("got %v", err)
	}
}
