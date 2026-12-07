package flux

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type tlsMaterial struct {
	certificate []byte
	privateKey  []byte
}

func testTLSMaterial(t *testing.T, expired bool) tlsMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	notAfter := now.Add(time.Hour)
	if expired {
		notAfter = now.Add(-time.Second)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rcgen self signed cert"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return tlsMaterial{
		certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		privateKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
}

func writeTLSFiles(t *testing.T, certificate, privateKey []byte) (*string, *string) {
	t.Helper()
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "flux.crt")
	privateKeyPath := filepath.Join(directory, "flux.key")
	if err := os.WriteFile(certificatePath, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	return &certificatePath, &privateKeyPath
}

func assertTLSError(t *testing.T, err, want error, text string) {
	t.Helper()
	if !errors.Is(err, want) || err.Error() != text {
		t.Fatalf("got %v, want %q", err, text)
	}
}

func TestLoadsValidFluxTlsFiles(t *testing.T) {
	material := testTLSMaterial(t, false)
	config, err := loadTLSFiles(t, material.certificate, material.privateKey)
	if err != nil || config == nil {
		t.Fatal(config, err)
	}
}

// The configuration serves gRPC over TLS to a client that trusts the
// certificate.
func TestConfiguresTonicWithValidatedFluxTls(t *testing.T) {
	material := testTLSMaterial(t, false)
	certificatePath, privateKeyPath := writeTLSFiles(t, material.certificate, material.privateKey)
	config, err := LoadServerTLS(certificatePath, privateKeyPath, false)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(config)))
	healthpb.RegisterHealthServer(server, health.NewServer())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(material.certificate)
	connection, err := grpc.NewClient(listener.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "localhost"})))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := healthpb.NewHealthClient(connection).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || response.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatal(response, err)
	}
}

func TestRejectsIncompleteFluxTlsConfiguration(t *testing.T) {
	material := testTLSMaterial(t, false)
	certificatePath, _ := writeTLSFiles(t, material.certificate, material.privateKey)
	_, err := LoadServerTLS(certificatePath, nil, false)
	assertTLSError(t, err, ErrTLSIncompleteConfiguration, "FLUX_TLS_CERT_PATH and FLUX_TLS_KEY_PATH must both be set")
}

func TestRejectsUnreadableFluxTlsFilesWithoutExposingThePath(t *testing.T) {
	missing, key := "/tmp/flux-tls-does-not-exist.pem", "/tmp/key.pem"
	_, err := LoadServerTLS(&missing, &key, false)
	assertTLSError(t, err, ErrTLSCertificateRead, "cannot read Flux TLS certificate")
}

func TestRejectsInvalidFluxTlsPem(t *testing.T) {
	_, err := loadTLSFiles(t, []byte("not a certificate"), []byte("not a private key"))
	assertTLSError(t, err, ErrTLSInvalidCertificate, "Flux TLS certificate is invalid")
}

func TestRejectsFluxTlsCertificateAndPrivateKeyMismatch(t *testing.T) {
	certificate := testTLSMaterial(t, false)
	privateKey := testTLSMaterial(t, false)
	_, err := loadTLSFiles(t, certificate.certificate, privateKey.privateKey)
	assertTLSError(t, err, ErrTLSCertificateKeyMismatch, "Flux TLS certificate and private key do not match")
}

func TestRejectsAnExpiredFluxTlsLeafCertificate(t *testing.T) {
	material := testTLSMaterial(t, true)
	_, err := loadTLSFiles(t, material.certificate, material.privateKey)
	assertTLSError(t, err, ErrTLSCertificateNotValidNow, "Flux TLS certificate is not currently valid")
}

func TestRejectsAMissingOrInvalidFluxTlsPrivateKey(t *testing.T) {
	material := testTLSMaterial(t, false)
	_, err := loadTLSFiles(t, material.certificate, []byte("not a private key"))
	assertTLSError(t, err, ErrTLSInvalidPrivateKey, "Flux TLS private key is invalid")
}

func TestPermitsPlaintextOnlyWithTheExplicitDevelopmentOptIn(t *testing.T) {
	_, err := LoadServerTLS(nil, nil, false)
	assertTLSError(t, err, ErrTLSPlaintextNotAllowed, "Flux TLS is required unless FLUX_DEVELOPMENT_ALLOW_PLAINTEXT=true")
	if config, err := LoadServerTLS(nil, nil, true); config != nil || err != nil {
		t.Fatal(config, err)
	}
}

func loadTLSFiles(t *testing.T, certificate, privateKey []byte) (*tls.Config, error) {
	t.Helper()
	certificatePath, privateKeyPath := writeTLSFiles(t, certificate, privateKey)
	return LoadServerTLS(certificatePath, privateKeyPath, false)
}
