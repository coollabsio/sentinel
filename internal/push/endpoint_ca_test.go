package push

import (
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
)

type privateCA struct {
	caPEM  []byte
	server tls.Certificate
}

func newPrivateCA(t *testing.T) privateCA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "private ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return privateCA{
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		server: tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey},
	}
}

// startHTTPSServer answers every request with 200, with a certificate for
// localhost from the private CA.
func startHTTPSServer(t *testing.T, ca privateCA) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{ca.server}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return "https://localhost:" + port + "/"
}

func writeFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTrustsAServerCertificateFromThePrivateCaInTheFile(t *testing.T) {
	ca := newPrivateCA(t)
	url := startHTTPSServer(t, ca)
	path := writeFile(t, ca.caPEM)

	endpointCA, err := LoadEndpointCA(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(endpointCA) != 1 {
		t.Fatalf("got %d certificates", len(endpointCA))
	}
	// The client the pusher sends with.
	trusted := NewPusher(config.LoadForTest(), url, nil, &SharedStatus{}, endpointCA).client
	response, err := trusted.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("status %d", response.StatusCode)
	}

	untrusted := NewPusher(config.LoadForTest(), url, nil, &SharedStatus{}, nil).client
	if response, err := untrusted.Get(url); err == nil {
		response.Body.Close()
		t.Fatal("expected a certificate error")
	}
}

func TestAMissingFileNamesThePath(t *testing.T) {
	_, err := LoadEndpointCA("/nonexistent/coolify-ca.pem")
	var caErr *EndpointCAError
	if !errors.As(err, &caErr) {
		t.Fatalf("got %v", err)
	}
	want := "PUSH_ENDPOINT_CA_PATH /nonexistent/coolify-ca.pem: "
	if !strings.HasPrefix(err.Error(), want) {
		t.Fatal(err)
	}
}

func TestAFileWithoutAPemCertificateIsRefused(t *testing.T) {
	path := writeFile(t, []byte("not a certificate\n"))
	_, err := LoadEndpointCA(path)
	if err == nil || err.Error() != "PUSH_ENDPOINT_CA_PATH "+path+": the file has no PEM certificate" {
		t.Fatalf("got %v", err)
	}
}
