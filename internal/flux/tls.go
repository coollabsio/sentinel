package flux

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"time"
)

// TLSHandshakeTimeout closes connections that do not finish the TLS
// handshake in time.
const TLSHandshakeTimeout = 10 * time.Second

var (
	ErrTLSIncompleteConfiguration = errors.New("FLUX_TLS_CERT_PATH and FLUX_TLS_KEY_PATH must both be set")
	ErrTLSPlaintextNotAllowed     = errors.New("Flux TLS is required unless FLUX_DEVELOPMENT_ALLOW_PLAINTEXT=true")
	ErrTLSCertificateRead         = errors.New("cannot read Flux TLS certificate")
	ErrTLSPrivateKeyRead          = errors.New("cannot read Flux TLS private key")
	ErrTLSInvalidCertificate      = errors.New("Flux TLS certificate is invalid")
	ErrTLSInvalidPrivateKey       = errors.New("Flux TLS private key is invalid")
	ErrTLSCertificateNotValidNow  = errors.New("Flux TLS certificate is not currently valid")
	ErrTLSCertificateKeyMismatch  = errors.New("Flux TLS certificate and private key do not match")
)

// LoadServerTLS reads and checks the certificate chain and the private key
// of the gRPC listener. Unset (nil) paths mean no TLS, which needs the
// explicit development opt-in. It returns nil without TLS.
func LoadServerTLS(certificatePath, privateKeyPath *string, developmentAllowPlaintext bool) (*tls.Config, error) {
	switch {
	case certificatePath == nil && privateKeyPath == nil:
		if developmentAllowPlaintext {
			return nil, nil
		}
		return nil, ErrTLSPlaintextNotAllowed
	case certificatePath == nil || privateKeyPath == nil:
		return nil, ErrTLSIncompleteConfiguration
	}
	certificatePEM, err := os.ReadFile(*certificatePath)
	if err != nil {
		return nil, ErrTLSCertificateRead
	}
	privateKeyPEM, err := os.ReadFile(*privateKeyPath)
	if err != nil {
		return nil, ErrTLSPrivateKeyRead
	}
	chain := pemBlocks(certificatePEM, "CERTIFICATE")
	if len(chain) == 0 {
		return nil, ErrTLSInvalidCertificate
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, ErrTLSInvalidCertificate
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, ErrTLSCertificateNotValidNow
	}
	privateKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	public, ok := privateKey.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(leaf.PublicKey) {
		return nil, ErrTLSCertificateKeyMismatch
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: privateKey, Leaf: leaf}},
		NextProtos:   []string{"h2"},
	}, nil
}

func pemBlocks(data []byte, blockType string) [][]byte {
	var blocks [][]byte
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return blocks
		}
		if block.Type == blockType {
			blocks = append(blocks, block.Bytes)
		}
	}
}

// parsePrivateKey reads the first PKCS#8, PKCS#1 or SEC1 private key.
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, ErrTLSInvalidPrivateKey
		}
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, ErrTLSInvalidPrivateKey
		}
		switch signer := key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
			return signer.(crypto.Signer), nil
		}
		return nil, ErrTLSInvalidPrivateKey
	}
}
