package ingress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	maxImportCertificatePEM = 65536
	maxImportKeyPEM         = 16384
)

// validateImport checks the request fields that need no key or file.
func validateImport(request *controlv1.IngressCertificateImportRequest) error {
	if !validIngressHost(request.GetHost()) {
		return errors.New("The host of the certificate is invalid.")
	}
	if request.GetCertificatePem() == "" || len(request.GetCertificatePem()) > maxImportCertificatePEM {
		return fmt.Errorf("The certificate must have 1 to %d bytes.", maxImportCertificatePEM)
	}
	if request.GetPrivateKeyPem() == "" || len(request.GetPrivateKeyPem()) > maxImportKeyPEM {
		return fmt.Errorf("The private key must have 1 to %d bytes.", maxImportKeyPEM)
	}
	return nil
}

// importCertificate stores a certificate that another proxy obtained
// (ingress.certificate.import.v1). Only the issuer imports: it has the
// roots that the chain must verify against.
func importCertificate(root string, request *controlv1.IngressCertificateImportRequest, now time.Time) (*controlv1.IngressCertificateImportResult, error) {
	settings, ok := readIssuer(root)
	if !ok {
		return nil, errors.New("This server is not the certificate issuer of the cluster.")
	}
	keys := readKeys(root)
	if len(keys) == 0 {
		return nil, errors.New("The ingress TLS key is missing.")
	}
	identity, err := corrosion.ReadIdentity(root)
	if err != nil || identity == nil {
		return nil, errors.New("The cluster identity of this server is missing.")
	}
	roots, err := trustedRoots(root, settings)
	if err != nil {
		return nil, err
	}
	name := request.GetHost()
	leaf, err := verifyImport(name, request.GetCertificatePem(), request.GetPrivateKeyPem(), roots, now)
	if err != nil {
		return nil, err
	}
	owner := identity.OwnerNodeIP
	rows, err := corrosion.Query(owner, "SELECT certificate_pem FROM tls_certificates WHERE host = ? AND certificate_pem != ''", name)
	if err != nil {
		return nil, err
	}
	if len(rows) > 0 {
		if stored, ok := rows[0].Str(0); ok {
			if storedNotAfter := notAfter(stored); storedNotAfter >= leaf.NotAfter.Unix() {
				return &controlv1.IngressCertificateImportResult{Imported: false, NotAfterUnix: storedNotAfter}, nil
			}
		}
	}
	sealed, err := seal(keys[0], name, []byte(request.GetPrivateKeyPem()))
	if err != nil {
		return nil, err
	}
	if err := corrosion.PostTransaction(owner, []corrosion.Statement{{
		SQL:    "INSERT INTO tls_certificates (host, certificate_pem, key_sealed, not_after, status, error, next_attempt_at, updated_at) VALUES (?, ?, ?, ?, 'issued', '', 0, ?) ON CONFLICT (host) DO UPDATE SET certificate_pem = excluded.certificate_pem, key_sealed = excluded.key_sealed, not_after = excluded.not_after, status = excluded.status, error = excluded.error, next_attempt_at = excluded.next_attempt_at, updated_at = excluded.updated_at",
		Params: []any{name, request.GetCertificatePem(), sealed, leaf.NotAfter.Unix(), host.UnixSeconds()},
	}}); err != nil {
		return nil, err
	}
	return &controlv1.IngressCertificateImportResult{Imported: true, NotAfterUnix: leaf.NotAfter.Unix()}, nil
}

// verifyImport returns the leaf when the key matches it, it is valid for
// name at now, and its chain verifies against roots (nil: the system roots).
func verifyImport(name, certificatePEM, keyPEM string, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certificatePEM), []byte(keyPEM))
	if err != nil {
		return nil, errors.New("The certificate and the private key do not form a valid pair.")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("The certificate is invalid.")
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("An intermediate certificate is invalid.")
		}
		intermediates.AddCert(certificate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("The certificate is not valid for %s: %v", name, err)
	}
	return leaf, nil
}
