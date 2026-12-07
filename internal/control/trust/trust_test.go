package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control/trust/trusttest"
)

func controlTLSConfig(caPath string, version uint64) config.ControlTLSConfig {
	return config.ControlTLSConfig{CaPath: caPath, TrustBundleVersion: version}
}

func leafPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func privateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func readString(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s must not exist: %v", path, err)
	}
}

func TestValidatesTrustBundlesAsBoundedListsOfCaCertificates(t *testing.T) {
	first := trusttest.CAPEM(t, false)
	second := trusttest.CAPEM(t, false)

	if count, err := ValidateBundle(first + second); count != 2 || err != nil {
		t.Fatalf("ValidateBundle = %d, %v; want 2, nil", count, err)
	}
	for _, tc := range []struct{ name, bundle string }{
		{"empty", ""},
		{"garbage", "not a certificate"},
		{"invalid DER", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"},
		{"leaf certificate", first + leafPEM(t)},
		{"expired CA", trusttest.CAPEM(t, true)},
		{"private key", first + privateKeyPEM(t)},
		{"stray text", first + "trailing text\n"},
		{"unterminated", strings.TrimSuffix(strings.TrimRight(first, " \n"), "-----END CERTIFICATE-----")},
		{"too many", strings.Repeat(first, MaxBundleCertificates+1)},
		{"too large", first + strings.Repeat("\n", MaxBundleBytes)},
	} {
		if _, err := ValidateBundle(tc.bundle); err == nil {
			t.Errorf("%s must be rejected", tc.name)
		}
	}
}

func TestInstallsANewerTrustBundleAtomicallyAndKeepsThePreviousOne(t *testing.T) {
	root := t.TempDir()
	old := trusttest.CAPEM(t, false)
	newer := trusttest.CAPEM(t, false)
	cfg := trusttest.DirectoryConfig(t, root, old, 3)
	dual := old + newer

	if got := InstalledVersion(cfg); got != 3 {
		t.Fatalf("InstalledVersion = %d, want 3", got)
	}
	update, err := Install(cfg, 4, dual)
	if err != nil || update != (Update{InstalledVersion: 4, Changed: true}) {
		t.Fatalf("Install = %+v, %v", update, err)
	}

	if got := readString(t, cfg.CaPath); got != dual {
		t.Fatalf("bundle = %q, want the dual bundle", got)
	}
	if got := InstalledVersion(cfg); got != 4 {
		t.Fatalf("InstalledVersion = %d, want 4", got)
	}
	if got := readString(t, filepath.Join(root, "sentinel-flux-ca.pem.previous")); got != old {
		t.Fatalf("previous bundle = %q, want the old bundle", got)
	}
	if got := readString(t, filepath.Join(root, "sentinel-flux-ca.version.previous")); got != "3\n" {
		t.Fatalf("previous version = %q, want %q", got, "3\n")
	}
	assertMissing(t, filepath.Join(root, "sentinel-flux-ca.pem.update"))
	assertMissing(t, filepath.Join(root, "sentinel-flux-ca.version.update"))
	info, err := os.Stat(cfg.CaPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o644 {
		t.Fatalf("bundle mode = %o, want 644", mode)
	}

	// Re-delivery of the installed bundle is an idempotent no-op.
	update, err = Install(cfg, 4, dual)
	if err != nil || update != (Update{InstalledVersion: 4, Changed: false}) {
		t.Fatalf("second Install = %+v, %v", update, err)
	}
}

func TestRejectsTrustBundleDowngradesAndConflictingVersions(t *testing.T) {
	root := t.TempDir()
	old := trusttest.CAPEM(t, false)
	cfg := trusttest.DirectoryConfig(t, root, old, 5)
	other := trusttest.CAPEM(t, false)

	for _, tc := range []struct {
		version uint64
		bundle  string
	}{{4, other}, {5, other}, {6, "garbage"}} {
		if _, err := Install(cfg, tc.version, tc.bundle); err == nil {
			t.Errorf("Install(%d) must fail", tc.version)
		}
	}
	if got := readString(t, cfg.CaPath); got != old {
		t.Fatalf("bundle = %q, want the old bundle", got)
	}
	if got := InstalledVersion(cfg); got != 5 {
		t.Fatalf("InstalledVersion = %d, want 5", got)
	}
}

func TestFallsBackToTheConfiguredTrustBundleVersionWithoutAVersionFile(t *testing.T) {
	root := t.TempDir()
	caPath := filepath.Join(root, "sentinel-flux-ca.pem")
	if err := os.WriteFile(caPath, []byte(trusttest.CAPEM(t, false)), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := InstalledVersion(controlTLSConfig(caPath, 7)); got != 7 {
		t.Fatalf("InstalledVersion = %d, want 7", got)
	}
	if err := os.WriteFile(filepath.Join(root, "sentinel-flux-ca.version"), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := InstalledVersion(controlTLSConfig(caPath, 7)); got != 7 {
		t.Fatalf("InstalledVersion with a garbage version file = %d, want 7", got)
	}
}

func TestRestoresThePreviousTrustBundleWhenTheVersionCannotBeWritten(t *testing.T) {
	root := t.TempDir()
	old := trusttest.CAPEM(t, false)
	caPath := filepath.Join(root, "sentinel-flux-ca.pem")
	if err := os.WriteFile(caPath, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory in place of the version file makes the final rename fail.
	versionFile := filepath.Join(root, "sentinel-flux-ca.version")
	if err := os.Mkdir(versionFile, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versionFile, "blocker"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := controlTLSConfig(caPath, 1)

	_, err := Install(cfg, 2, old+trusttest.CAPEM(t, false))

	if err == nil || !strings.Contains(err.Error(), "previous bundle was restored") {
		t.Fatalf("Install error = %v, want the restored message", err)
	}
	if got := readString(t, caPath); got != old {
		t.Fatalf("bundle = %q, want the old bundle", got)
	}
	if got := InstalledVersion(cfg); got != 1 {
		t.Fatalf("InstalledVersion = %d, want 1", got)
	}
	assertMissing(t, filepath.Join(root, "sentinel-flux-ca.pem.update"))
	assertMissing(t, filepath.Join(root, "sentinel-flux-ca.version.update"))
}
