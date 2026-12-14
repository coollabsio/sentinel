package ingress

// corrosionStorage is the CertMagic storage of the certificate issuer. It
// keeps CertMagic's data in the Corrosion tables that every ingress Node
// and older Sentinel versions read:
//
//   - certificates/<issuer>/<host>/<host>.crt and .key: the tls_certificates
//     row of the host, with the private key sealed by the cluster TLS key.
//   - acme/<issuer>/users/default/default.json and .key: the acme_accounts
//     row of the directory, in the credentials form of the Rust build.
//   - acme/<issuer>/challenge_tokens/<host>.json: the acme_challenges rows of
//     the host. A stored answer returns only after every ingress Node that the
//     host resolves to serves it, so Corrosion replication cannot fail a
//     validation.
//
// The certificate metadata (.json, with the ACME renewal information) stays
// in memory: without it, CertMagic fetches the renewal information again.
// Locks are local, because Coolify selects one issuer for each cluster.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
)

const accountUser = "default"

type corrosionStorage struct {
	// directories maps a CertMagic issuer key to its ACME directory URL.
	directories map[string]string

	mu      sync.Mutex
	owner   string
	keys    []tlsKey
	ingress []netip.Addr
	// meta is the CertMagic metadata of each host's certificate.
	meta map[string][]byte
	// keyPEM is a private key that CertMagic stored before its certificate.
	keyPEM map[string][]byte
	// accountURL is an account registration stored before its key.
	accountURL map[string]string
	// other holds keys that have no Corrosion table.
	other map[string][]byte
	locks map[string]chan struct{}
}

func newCorrosionStorage(directoryURLs ...string) *corrosionStorage {
	s := &corrosionStorage{
		directories: map[string]string{},
		meta:        map[string][]byte{},
		keyPEM:      map[string][]byte{},
		accountURL:  map[string]string{},
		other:       map[string][]byte{},
		locks:       map[string]chan struct{}{},
	}
	for _, url := range directoryURLs {
		if url != "" {
			s.directories[certmagic.StorageKeys.Safe((&certmagic.ACMEIssuer{CA: url}).IssuerKey())] = url
		}
	}
	return s
}

// update sets what the next tick read: the Corrosion owner, the cluster
// TLS keys (current first), and the public addresses of the ingress Nodes.
func (s *corrosionStorage) update(owner string, keys []tlsKey, ingress []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owner, s.keys, s.ingress = owner, keys, ingress
}

func (s *corrosionStorage) state() (string, []tlsKey, []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owner, s.keys, s.ingress
}

// storageKey is a parsed CertMagic key.
type storageKey struct {
	kind      string // "certificate", "account", "challenge", or "" for others
	directory string // the directory URL of an account
	host      string
	ext       string
}

func parseStorageKey(directories map[string]string, key string) storageKey {
	parts := strings.Split(key, "/")
	switch {
	case len(parts) == 4 && parts[0] == "certificates":
		for _, ext := range []string{"crt", "key", "json"} {
			if name, ok := strings.CutSuffix(parts[3], "."+ext); ok && name == parts[2] && validIngressHost(name) {
				return storageKey{kind: "certificate", host: name, ext: ext}
			}
		}
	case len(parts) == 5 && parts[0] == "acme" && parts[2] == "users" && parts[3] == accountUser:
		if directory, ok := directories[parts[1]]; ok {
			if parts[4] == accountUser+".json" {
				return storageKey{kind: "account", directory: directory, ext: "json"}
			}
			if parts[4] == accountUser+".key" {
				return storageKey{kind: "account", directory: directory, ext: "key"}
			}
		}
	case len(parts) == 4 && parts[0] == "acme" && parts[2] == "challenge_tokens":
		if name, ok := strings.CutSuffix(parts[3], ".json"); ok && validIngressHost(name) {
			return storageKey{kind: "challenge", host: name}
		}
	}
	return storageKey{}
}

type certificateRecord struct {
	certificatePEM string
	keySealed      string
	updatedAt      int64
}

func (s *corrosionStorage) certificate(name string) (certificateRecord, error) {
	owner, _, _ := s.state()
	rows, err := corrosion.Query(owner, "SELECT certificate_pem, key_sealed, updated_at FROM tls_certificates WHERE host = ? AND certificate_pem != '' AND key_sealed != ''", name)
	if err != nil {
		return certificateRecord{}, err
	}
	for _, row := range rows {
		certificatePEM, ok1 := row.Str(0)
		keySealed, ok2 := row.Str(1)
		updatedAt, ok3 := row.I64(2)
		if ok1 && ok2 && ok3 {
			return certificateRecord{certificatePEM, keySealed, updatedAt}, nil
		}
	}
	return certificateRecord{}, fs.ErrNotExist
}

type accountRecord struct {
	credentials accountCredentials
	der         []byte
	updatedAt   int64
}

func (s *corrosionStorage) account(directory string) (accountRecord, error) {
	owner, keys, _ := s.state()
	rows, err := corrosion.Query(owner, "SELECT credentials_sealed, updated_at FROM acme_accounts WHERE directory_url = ? AND credentials_sealed != ''", directory)
	if err != nil {
		return accountRecord{}, err
	}
	for _, row := range rows {
		sealed, ok1 := row.Str(0)
		updatedAt, ok2 := row.I64(1)
		if !ok1 || !ok2 {
			continue
		}
		plain, err := openAny(keys, accountContext(directory), sealed)
		if err != nil {
			return accountRecord{}, err
		}
		credentials, der, err := decodeCredentials(plain)
		if err != nil {
			return accountRecord{}, err
		}
		return accountRecord{credentials, der, updatedAt}, nil
	}
	return accountRecord{}, fs.ErrNotExist
}

func (s *corrosionStorage) Load(ctx context.Context, key string) ([]byte, error) {
	parsed := parseStorageKey(s.directories, key)
	switch parsed.kind {
	case "certificate":
		record, err := s.certificate(parsed.host)
		if err != nil {
			return nil, err
		}
		switch parsed.ext {
		case "crt":
			return []byte(record.certificatePEM), nil
		case "key":
			_, keys, _ := s.state()
			return openAny(keys, parsed.host, record.keySealed)
		}
		s.mu.Lock()
		meta, ok := s.meta[parsed.host]
		s.mu.Unlock()
		if ok {
			return meta, nil
		}
		return json.Marshal(certmagic.CertificateResource{SANs: []string{parsed.host}})
	case "account":
		record, err := s.account(parsed.directory)
		if err != nil {
			return nil, err
		}
		if parsed.ext == "json" {
			return json.Marshal(acme.Account{Status: acme.StatusValid, Location: record.credentials.ID})
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: record.der}), nil
	case "challenge":
		// Every ingress Node serves the answers from acme_challenges, so
		// CertMagic does not need to read them back.
		return nil, fs.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if value, ok := s.other[key]; ok {
		return value, nil
	}
	return nil, fs.ErrNotExist
}

func (s *corrosionStorage) Store(ctx context.Context, key string, value []byte) error {
	parsed := parseStorageKey(s.directories, key)
	switch parsed.kind {
	case "certificate":
		return s.storeCertificate(parsed, value)
	case "account":
		return s.storeAccount(parsed, value)
	case "challenge":
		return s.storeChallenge(ctx, parsed.host, value)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.other[key] = value
	return nil
}

// storeCertificate writes the certificate row when CertMagic stores the
// certificate, with the private key it stored just before.
func (s *corrosionStorage) storeCertificate(parsed storageKey, value []byte) error {
	s.mu.Lock()
	switch parsed.ext {
	case "key":
		s.keyPEM[parsed.host] = value
		s.mu.Unlock()
		return nil
	case "json":
		s.meta[parsed.host] = value
		s.mu.Unlock()
		return nil
	}
	privateKeyPEM, ok := s.keyPEM[parsed.host]
	delete(s.keyPEM, parsed.host)
	owner, keys := s.owner, s.keys
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("the private key of %s was not stored before its certificate", parsed.host)
	}
	if len(keys) == 0 {
		return errors.New("The ingress TLS key is missing.")
	}
	sealed, err := seal(keys[0], parsed.host, privateKeyPEM)
	if err != nil {
		return err
	}
	certificatePEM := string(value)
	return corrosion.PostTransaction(owner, []corrosion.Statement{{
		SQL:    "INSERT INTO tls_certificates (host, certificate_pem, key_sealed, not_after, status, error, next_attempt_at, updated_at) VALUES (?, ?, ?, ?, 'issued', '', 0, ?) ON CONFLICT (host) DO UPDATE SET certificate_pem = excluded.certificate_pem, key_sealed = excluded.key_sealed, not_after = excluded.not_after, status = excluded.status, error = excluded.error, next_attempt_at = excluded.next_attempt_at, updated_at = excluded.updated_at",
		Params: []any{parsed.host, certificatePEM, sealed, notAfter(certificatePEM), host.UnixSeconds()},
	}})
}

// storeAccount writes the account row when CertMagic stores the account
// key, with the account URL of the registration it stored just before.
// The row keeps the credentials form that older Sentinel versions read.
func (s *corrosionStorage) storeAccount(parsed storageKey, value []byte) error {
	if parsed.ext == "json" {
		var account acme.Account
		if err := json.Unmarshal(value, &account); err != nil || account.Location == "" {
			return errors.New("The ACME account has no URL.")
		}
		s.mu.Lock()
		s.accountURL[parsed.directory] = account.Location
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	accountURL, ok := s.accountURL[parsed.directory]
	delete(s.accountURL, parsed.directory)
	owner, keys := s.owner, s.keys
	s.mu.Unlock()
	if !ok {
		return errors.New("The ACME account was not stored before its key.")
	}
	if len(keys) == 0 {
		return errors.New("The ingress TLS key is missing.")
	}
	privateKey, err := certmagic.PEMDecodePrivateKey(value)
	if err != nil {
		return err
	}
	key, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return errors.New("The ACME account key must be a P-256 key.")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	directory := parsed.directory
	credentials := accountCredentials{ID: accountURL, KeyPKCS8: base64.RawURLEncoding.EncodeToString(der), Directory: &directory}
	sealed, err := seal(keys[0], accountContext(directory), credentials.encode())
	if err != nil {
		return err
	}
	return corrosion.PostTransaction(owner, []corrosion.Statement{{
		SQL:    "INSERT INTO acme_accounts (directory_url, credentials_sealed, updated_at) VALUES (?, ?, ?) ON CONFLICT (directory_url) DO UPDATE SET credentials_sealed = excluded.credentials_sealed, updated_at = excluded.updated_at",
		Params: []any{directory, sealed, host.UnixSeconds()},
	}})
}

// storeChallenge writes an HTTP-01 answer and waits until every ingress
// Node that the host resolves to serves it.
func (s *corrosionStorage) storeChallenge(ctx context.Context, name string, value []byte) error {
	var answer acme.Challenge
	if err := json.Unmarshal(value, &answer); err != nil {
		return err
	}
	if answer.Type != acme.ChallengeTypeHTTP01 {
		return fmt.Errorf("The challenge type %s is not supported.", answer.Type)
	}
	owner, _, ingress := s.state()
	targets, err := checkDNS(ctx, name, ingress)
	if err != nil {
		return err
	}
	if err := corrosion.PostTransaction(owner, []corrosion.Statement{{
		SQL:    "INSERT INTO acme_challenges (token, host, key_authorization, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (token) DO UPDATE SET host = excluded.host, key_authorization = excluded.key_authorization, expires_at = excluded.expires_at",
		Params: []any{answer.Token, name, answer.KeyAuthorization, host.UnixSeconds() + challengeTTL},
	}}); err != nil {
		return err
	}
	return selfCheck(ctx, name, answer.Token, answer.KeyAuthorization, targets)
}

func (s *corrosionStorage) Delete(ctx context.Context, key string) error {
	parsed := parseStorageKey(s.directories, key)
	switch parsed.kind {
	case "certificate", "account":
		// The issuer tick removes the rows of hosts without a route.
		// CertMagic deletes these keys only to undo a failed write.
		s.mu.Lock()
		delete(s.keyPEM, parsed.host)
		delete(s.accountURL, parsed.directory)
		s.mu.Unlock()
		return nil
	case "challenge":
		owner, _, _ := s.state()
		return corrosion.PostTransaction(owner, []corrosion.Statement{{
			SQL:    "DELETE FROM acme_challenges WHERE host = ?",
			Params: []any{parsed.host},
		}})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.other, key)
	return nil
}

func (s *corrosionStorage) Exists(ctx context.Context, key string) bool {
	_, err := s.Stat(ctx, key)
	return err == nil
}

// List lists only the account of a directory: CertMagic lists the users
// prefix to find the account.
func (s *corrosionStorage) List(ctx context.Context, prefix string, recursive bool) ([]string, error) {
	parts := strings.Split(prefix, "/")
	if len(parts) == 3 && parts[0] == "acme" && parts[2] == "users" {
		if directory, ok := s.directories[parts[1]]; ok {
			if _, err := s.account(directory); err == nil {
				return []string{prefix + "/" + accountUser}, nil
			}
		}
	}
	return nil, fs.ErrNotExist
}

func (s *corrosionStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	parts := strings.Split(key, "/")
	if len(parts) == 4 && parts[0] == "acme" && parts[2] == "users" && parts[3] == accountUser {
		if directory, ok := s.directories[parts[1]]; ok {
			record, err := s.account(directory)
			if err != nil {
				return certmagic.KeyInfo{}, err
			}
			return certmagic.KeyInfo{Key: key, Modified: time.Unix(record.updatedAt, 0), IsTerminal: false}, nil
		}
	}
	parsed := parseStorageKey(s.directories, key)
	switch parsed.kind {
	case "certificate":
		record, err := s.certificate(parsed.host)
		if err != nil {
			return certmagic.KeyInfo{}, err
		}
		return certmagic.KeyInfo{Key: key, Modified: time.Unix(record.updatedAt, 0), IsTerminal: true}, nil
	case "account":
		record, err := s.account(parsed.directory)
		if err != nil {
			return certmagic.KeyInfo{}, err
		}
		return certmagic.KeyInfo{Key: key, Modified: time.Unix(record.updatedAt, 0), IsTerminal: true}, nil
	case "challenge":
		return certmagic.KeyInfo{}, fs.ErrNotExist
	}
	value, err := s.Load(ctx, key)
	if err != nil {
		return certmagic.KeyInfo{}, err
	}
	return certmagic.KeyInfo{Key: key, Size: int64(len(value)), IsTerminal: true}, nil
}

// Lock takes a lock of this process only: one issuer runs per cluster.
func (s *corrosionStorage) Lock(ctx context.Context, name string) error {
	for {
		s.mu.Lock()
		held, taken := s.locks[name]
		if !taken {
			s.locks[name] = make(chan struct{})
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-held:
		}
	}
}

func (s *corrosionStorage) Unlock(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.locks[name]; ok {
		close(held)
		delete(s.locks, name)
	}
	return nil
}
