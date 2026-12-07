// Package trusttest builds trust bundle fixtures for tests.
package trusttest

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
	"strconv"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
)

// CAPEM is a fresh self-signed CA certificate in PEM, valid since two days
// ago and until tomorrow, or until yesterday when expired is true.
func CAPEM(t testing.TB, expired bool) string {
	t.Helper()
	now := time.Now()
	notAfter := now.Add(24 * time.Hour)
	if expired {
		notAfter = now.Add(-24 * time.Hour)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "rcgen self signed cert"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// DirectoryConfig writes bundle to dir/sentinel-flux-ca.pem and version to
// dir/sentinel-flux-ca.version, and returns a config for that bundle whose
// configured version is 1.
func DirectoryConfig(t testing.TB, dir, bundle string, version uint64) config.ControlTLSConfig {
	t.Helper()
	caPath := filepath.Join(dir, "sentinel-flux-ca.pem")
	if err := os.WriteFile(caPath, []byte(bundle), 0o644); err != nil {
		t.Fatal(err)
	}
	versionFile := filepath.Join(dir, "sentinel-flux-ca.version")
	if err := os.WriteFile(versionFile, []byte(strconv.FormatUint(version, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return config.ControlTLSConfig{CaPath: caPath, TrustBundleVersion: 1}
}
