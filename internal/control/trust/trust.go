// Package trust manages the Flux CA trust bundle that Sentinel uses to verify
// Flux.
//
// The bundle lives at FLUX_CA_PATH; its version lives next to it in a
// ".version" file, the same pair that the SSH install and repair scripts
// write. Coolify can replace the pair over the authenticated Flux channel
// (trust.bundle.update.v1) to stage a CA rotation. The TLS client reads the
// bundle from disk on every connection, so an update applies to the next
// connection without a restart.
package trust

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
)

// MaxBundleBytes bounds the encoded bundle. A CA certificate is about 1 KiB.
const MaxBundleBytes int = 64 * 1024

// MaxBundleCertificates bounds the bundle: a rotation needs two CAs, so leave
// room without accepting arbitrary lists.
const MaxBundleCertificates int = 8

const versionFileBytes = 32

// Update is the outcome of Install.
type Update struct {
	InstalledVersion uint64
	Changed          bool
}

// versionPath is the version file next to the bundle at caPath: the file
// name's extension is replaced with "version", as Rust's Path::with_extension.
func versionPath(caPath string) string {
	trimmed := strings.TrimRight(caPath, "/")
	dir, name := filepath.Split(trimmed)
	if name == "" || name == ".." {
		return caPath
	}
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	return dir + name + ".version"
}

// InstalledVersion is the version of the installed bundle: the version file
// written next to the bundle when it is present and valid, otherwise the
// configured version.
func InstalledVersion(cfg config.ControlTLSConfig) uint64 {
	if version, ok := readVersion(versionPath(cfg.CaPath)); ok {
		return version
	}
	return cfg.TrustBundleVersion
}

func readVersion(path string) (uint64, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > versionFileBytes {
		return 0, false
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	// Rust's u64 parsing accepts one leading '+'.
	text := strings.TrimSpace(string(contents))
	version, err := strconv.ParseUint(strings.TrimPrefix(text, "+"), 10, 64)
	if err != nil || version == 0 {
		return 0, false
	}
	return version, true
}

// ValidateBundle checks that bundle contains only PEM CA certificates that are
// not expired, and returns how many it contains.
func ValidateBundle(bundle string) (int, error) {
	if strings.TrimSpace(bundle) == "" {
		return 0, errors.New("The trust bundle is empty.")
	}
	if len(bundle) > MaxBundleBytes {
		return 0, errors.New("The trust bundle exceeds the size limit.")
	}
	// Only certificate blocks and blank lines are allowed, so a private key or
	// stray text never reaches the trust store.
	inside := false
	for _, line := range strings.Split(bundle, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case !inside && line == "":
		case !inside && line == "-----BEGIN CERTIFICATE-----":
			inside = true
		case inside && line == "-----END CERTIFICATE-----":
			inside = false
		case inside && !strings.HasPrefix(line, "-----"):
		default:
			return 0, errors.New("The trust bundle may contain only PEM certificates.")
		}
	}
	if inside {
		return 0, errors.New("The trust bundle has an unterminated certificate.")
	}
	certificates, err := PEMCertificates(bundle)
	if err != nil {
		return 0, errors.New("The trust bundle is not valid PEM.")
	}
	if len(certificates) == 0 {
		return 0, errors.New("The trust bundle has no certificates.")
	}
	if len(certificates) > MaxBundleCertificates {
		return 0, errors.New("The trust bundle has too many certificates.")
	}
	now := time.Now().Unix()
	for _, der := range certificates {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return 0, errors.New("The trust bundle has an invalid certificate.")
		}
		if !parsed.BasicConstraintsValid || !parsed.IsCA {
			return 0, errors.New("Every trust bundle certificate must be a CA certificate.")
		}
		if parsed.NotAfter.Unix() <= now {
			return 0, errors.New("The trust bundle has an expired CA certificate.")
		}
	}
	return len(certificates), nil
}

// Install installs bundlePEM as trust bundle version.
//
// The bundle is written before the version file, so a crash in between leaves
// a newer bundle under the older version: Sentinel keeps reporting the older
// version and Coolify delivers the bundle again. The replaced bundle and
// version stay as ".previous" files, and a failed version write restores the
// previous bundle.
func Install(cfg config.ControlTLSConfig, version uint64, bundlePEM string) (Update, error) {
	caPath := cfg.CaPath
	installed := InstalledVersion(cfg)
	if version == 0 {
		return Update{}, errors.New("The trust bundle version is invalid.")
	}
	if version < installed {
		return Update{}, fmt.Errorf("Trust bundle version %d is older than installed version %d.", version, installed)
	}
	if version == installed {
		if current, err := os.ReadFile(caPath); err == nil && string(current) == bundlePEM {
			return Update{InstalledVersion: installed}, nil
		}
		return Update{}, fmt.Errorf("Trust bundle version %d is already installed with different contents.", version)
	}
	if _, err := ValidateBundle(bundlePEM); err != nil {
		return Update{}, err
	}

	versionFile := versionPath(caPath)
	previousBundle := caPath + ".previous"
	stagedBundle := caPath + ".update"
	stagedVersion := versionFile + ".update"
	hadBundle := isFile(caPath)
	err := func() error {
		if err := writeSynced(stagedBundle, []byte(bundlePEM)); err != nil {
			return err
		}
		if err := writeSynced(stagedVersion, []byte(strconv.FormatUint(version, 10)+"\n")); err != nil {
			return err
		}
		if hadBundle {
			if copyFile(caPath, previousBundle) != nil {
				return errors.New("Cannot keep the previous trust bundle.")
			}
			if isFile(versionFile) {
				_ = copyFile(versionFile, versionFile+".previous")
			}
		}
		if os.Rename(stagedBundle, caPath) != nil {
			return errors.New("Cannot replace the trust bundle.")
		}
		if os.Rename(stagedVersion, versionFile) != nil {
			var restored bool
			if hadBundle {
				restored = copyFile(previousBundle, stagedBundle) == nil && os.Rename(stagedBundle, caPath) == nil
			} else {
				restored = os.Remove(caPath) == nil
			}
			if restored {
				return errors.New("Cannot record the trust bundle version. The previous bundle was restored.")
			}
			return errors.New("Cannot record the trust bundle version or restore the previous bundle.")
		}
		syncDirectory(filepath.Dir(caPath))
		return nil
	}()
	_ = os.Remove(stagedBundle)
	_ = os.Remove(stagedVersion)
	if err != nil {
		return Update{}, err
	}
	slog.Info("Sentinel installed a new Flux trust bundle", "version", version)
	return Update{InstalledVersion: version, Changed: true}, nil
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func writeSynced(path string, contents []byte) error {
	_ = os.Remove(path)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errors.New("Cannot stage the trust bundle.")
	}
	defer file.Close()
	_, err = file.Write(contents)
	if err == nil {
		err = file.Chmod(0o644)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return errors.New("Cannot write the trust bundle.")
	}
	return nil
}

// copyFile copies a regular file with its permission bits, as Rust's fs::copy.
func copyFile(from, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("the source path is not a regular file")
	}
	mode := info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer target.Close()
	targetInfo, err := target.Stat()
	if err != nil {
		return err
	}
	if targetInfo.Mode().IsRegular() {
		if err := target.Chmod(mode); err != nil {
			return err
		}
	}
	_, err = io.Copy(target, source)
	return err
}

func syncDirectory(path string) {
	if directory, err := os.Open(path); err == nil {
		_ = directory.Sync()
		directory.Close()
	}
}
