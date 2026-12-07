package ingress

import (
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/trust"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// HTTPS for the ingress. Certificates live in Corrosion: tls_certificates
// holds each host's PEM chain and its private key, sealed with the cluster
// TLS key; acme_challenges holds the HTTP-01 answers that every ingress Node
// serves, so the CA can validate through any of them.
//
// Coolify sends the cluster TLS key only to ingress Nodes. The renderer
// writes the usable certificates of routed hosts to files that only the
// Caddy user reads and loads them with load_files, so private keys never
// enter the Caddy JSON, which is world-readable.

const (
	keyLength            = 32
	keyFile              = "etc/coolify/network/ingress-tls.key"
	previousKeyFile      = "etc/coolify/network/ingress-tls.previous.key"
	sealedKeyIDFile      = "etc/coolify/network/ingress-tls.sealed-key-id"
	keyDir               = "etc/coolify/network"
	issuerFile           = "etc/coolify/network/ingress-acme.json"
	acmeCAFile           = "etc/coolify/network/ingress-acme-ca.pem"
	maxACMECALength      = 65_536
	maxIngressAddrs      = 64
	certificatesDir      = "var/lib/coolify-ingress/certs"
	challengesQuerySQL   = "SELECT host, token, key_authorization FROM acme_challenges WHERE expires_at > unixepoch() ORDER BY host, token"
	certificatesQuerySQL = "SELECT host, certificate_pem, key_sealed FROM tls_certificates WHERE certificate_pem != '' AND key_sealed != '' ORDER BY host"
	nonceLength          = chacha20poly1305.NonceSize
	invalidSealedKey     = "A sealed certificate key is invalid."
)

// tlsKey is the cluster TLS key.
type tlsKey = [keyLength]byte

func validateTLSRequest(request *controlv1.IngressReconcileRequest) error {
	if request.GetTlsEnabled() && !request.GetEnabled() {
		return errors.New("HTTPS needs the ingress to be enabled.")
	}
	keyValid := len(request.GetTlsKey()) == 0
	if request.GetTlsEnabled() {
		keyValid = len(request.GetTlsKey()) == keyLength
	}
	if !keyValid {
		return errors.New("The ingress TLS key is invalid.")
	}
	previous := request.GetTlsPreviousKey()
	if len(previous) > 0 && (!request.GetTlsEnabled() || len(previous) != keyLength) {
		return errors.New("The previous ingress TLS key is invalid.")
	}
	if len(previous) > 0 && string(previous) == string(request.GetTlsKey()) {
		return errors.New("The previous ingress TLS key must differ from the current key.")
	}
	if request.GetTlsIssuer() && !request.GetTlsEnabled() {
		return errors.New("The certificate issuer needs HTTPS to be enabled.")
	}
	if !request.GetTlsIssuer() {
		if request.GetAcmeDirectoryUrl() != "" || len(request.GetIngressPublicIps()) > 0 || request.GetAcmeCaPem() != "" {
			return errors.New("Only the certificate issuer gets ACME settings.")
		}
		return nil
	}
	directory, err := url.Parse(request.GetAcmeDirectoryUrl())
	if err != nil || directory.Scheme == "" || (directory.Scheme == "https" && directory.Host == "") {
		return errors.New("The ACME directory URL is invalid.")
	}
	if directory.Scheme != "https" || len(request.GetAcmeDirectoryUrl()) > 2048 {
		return errors.New("The ACME directory URL must use HTTPS.")
	}
	if ca := request.GetAcmeCaPem(); ca != "" {
		certificates, err := trust.PEMCertificates(ca)
		if len(ca) > maxACMECALength || err != nil || len(certificates) == 0 {
			return errors.New("The ACME CA certificate is invalid.")
		}
	}
	if len(request.GetIngressPublicIps()) == 0 || len(request.GetIngressPublicIps()) > maxIngressAddrs {
		return fmt.Errorf("The certificate issuer needs 1 to %d ingress addresses.", maxIngressAddrs)
	}
	for _, address := range request.GetIngressPublicIps() {
		if _, ok := parseIP(address); !ok {
			return errors.New("An ingress address is invalid.")
		}
	}
	return nil
}

// issuerSettings is what the certificate issuer needs to run without
// Coolify. It is stored as JSON in issuerFile.
type issuerSettings struct {
	DirectoryURL string `json:"directory_url"`
	// PublicIPs are the public addresses of the ingress Nodes.
	PublicIPs []string `json:"public_ips"`
	// CustomCA makes the issuer trust only acmeCAFile for the directory.
	CustomCA bool `json:"custom_ca"`
}

// encode is the serde_json form of the settings.
func (s issuerSettings) encode() []byte {
	out := []byte(`{"directory_url":`)
	out = appendString(out, s.DirectoryURL)
	out = append(out, `,"public_ips":[`...)
	for i, ip := range s.PublicIPs {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendString(out, ip)
	}
	out = append(out, `],"custom_ca":`...)
	out = strconv.AppendBool(out, s.CustomCA)
	return append(out, '}')
}

// readIssuer returns the issuer settings when this Node is the certificate
// issuer.
func readIssuer(root string) (issuerSettings, bool) {
	contents, err := os.ReadFile(filepath.Join(root, issuerFile))
	if err != nil {
		return issuerSettings{}, false
	}
	var raw struct {
		DirectoryURL *string   `json:"directory_url"`
		PublicIPs    *[]string `json:"public_ips"`
		CustomCA     bool      `json:"custom_ca"`
	}
	if json.Unmarshal(contents, &raw) != nil || raw.DirectoryURL == nil || raw.PublicIPs == nil {
		return issuerSettings{}, false
	}
	settings := issuerSettings{DirectoryURL: *raw.DirectoryURL, CustomCA: raw.CustomCA}
	for _, text := range *raw.PublicIPs {
		address, ok := parseIP(text)
		if !ok {
			return issuerSettings{}, false
		}
		settings.PublicIPs = append(settings.PublicIPs, address.String())
	}
	return settings, true
}

// applyTLS stores or removes the cluster TLS key, which is the HTTPS switch
// of this Node. The renderer removes certificate files after Caddy dropped
// them.
func applyTLS(root string, request *controlv1.IngressReconcileRequest) error {
	if !request.GetTlsIssuer() {
		if err := removeTLSFile(filepath.Join(root, issuerFile)); err != nil {
			return err
		}
		if err := removeTLSFile(filepath.Join(root, sealedKeyIDFile)); err != nil {
			return err
		}
	}
	if request.GetAcmeCaPem() == "" {
		if err := removeTLSFile(filepath.Join(root, acmeCAFile)); err != nil {
			return err
		}
	}
	if len(request.GetTlsPreviousKey()) == 0 {
		if err := removeTLSFile(filepath.Join(root, previousKeyFile)); err != nil {
			return err
		}
	}
	if !request.GetTlsEnabled() {
		return removeTLSFile(filepath.Join(root, keyFile))
	}
	directory := filepath.Join(root, keyDir)
	if os.MkdirAll(directory, 0o777) != nil || os.Chmod(directory, 0o700) != nil {
		return errors.New("The ingress TLS key directory could not be created.")
	}
	if _, err := host.WriteIfChanged(filepath.Join(root, keyFile), request.GetTlsKey(), 0o600); err != nil {
		return err
	}
	if previous := request.GetTlsPreviousKey(); len(previous) > 0 {
		if _, err := host.WriteIfChanged(filepath.Join(root, previousKeyFile), previous, 0o600); err != nil {
			return err
		}
	}
	if request.GetTlsIssuer() {
		settings := issuerSettings{
			DirectoryURL: request.GetAcmeDirectoryUrl(),
			PublicIPs:    []string{},
			CustomCA:     request.GetAcmeCaPem() != "",
		}
		for _, text := range request.GetIngressPublicIps() {
			if address, ok := parseIP(text); ok {
				settings.PublicIPs = append(settings.PublicIPs, address.String())
			}
		}
		if settings.CustomCA {
			if _, err := host.WriteIfChanged(filepath.Join(root, acmeCAFile), []byte(request.GetAcmeCaPem()), 0o600); err != nil {
				return err
			}
		}
		if _, err := host.WriteIfChanged(filepath.Join(root, issuerFile), settings.encode(), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// removeTLS removes the TLS key and every certificate file. The caller holds
// the ingress lock and has removed the Caddy configuration.
func removeTLS(root string) error {
	for _, name := range []string{issuerFile, acmeCAFile, keyFile, previousKeyFile, sealedKeyIDFile} {
		if err := removeTLSFile(filepath.Join(root, name)); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(filepath.Join(root, certificatesDir)); err != nil {
		return errors.New("The ingress certificates could not be removed.")
	}
	return nil
}

func removeTLSFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("A managed ingress TLS file could not be removed.")
	}
	return nil
}

func readKeyFile(path string) (tlsKey, bool) {
	contents, err := os.ReadFile(path)
	if err != nil || len(contents) != keyLength {
		return tlsKey{}, false
	}
	return tlsKey(contents), true
}

// readKeys returns the keys that open a sealed row: the current key first,
// then the earlier key during a rotation. Empty when HTTPS is disabled on
// this Node.
func readKeys(root string) []tlsKey {
	key, ok := readKeyFile(filepath.Join(root, keyFile))
	if !ok {
		return nil
	}
	keys := []tlsKey{key}
	if previous, ok := readKeyFile(filepath.Join(root, previousKeyFile)); ok {
		keys = append(keys, previous)
	}
	return keys
}

// writeSealedKeyID records that every row is sealed with key, as the
// lowercase hex SHA-256 of the key, which Coolify computes too to see that a
// rotation finished.
func writeSealedKeyID(root string, key tlsKey) error {
	_, err := host.WriteIfChanged(filepath.Join(root, sealedKeyIDFile), []byte(host.Hash(key[:])), 0o600)
	return err
}

// issuerKeyID is the key ID from writeSealedKeyID on the issuer, and empty
// elsewhere.
func issuerKeyID(root string) string {
	if _, ok := readIssuer(root); !ok {
		return ""
	}
	id, err := os.ReadFile(filepath.Join(root, sealedKeyIDFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(host.Lossy(id))
}

// seal seals a secret for context (a certificate's host, or an ACME
// account's directory): base64 of a random nonce followed by the
// ChaCha20-Poly1305 ciphertext, with the context as associated data, so a
// row copied to another host does not open.
func seal(key tlsKey, context string, secret []byte) (string, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return "", errors.New("The ingress TLS key is invalid.")
	}
	nonce := make([]byte, nonceLength, nonceLength+len(secret)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.New("No random nonce is available.")
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, secret, []byte(context))), nil
}

// open opens a secret from seal for the same context.
func open(key tlsKey, context, sealed string) ([]byte, error) {
	invalid := errors.New(invalidSealedKey)
	// The Rust decoder rejects the line breaks that Go's decoder skips.
	if strings.ContainsAny(sealed, "\r\n") {
		return nil, invalid
	}
	data, err := base64.StdEncoding.Strict().DecodeString(sealed)
	if err != nil || len(data) <= nonceLength {
		return nil, invalid
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, errors.New("The ingress TLS key is invalid.")
	}
	plain, err := aead.Open(nil, data[:nonceLength], data[nonceLength:], []byte(context))
	if err != nil {
		return nil, invalid
	}
	return plain, nil
}

// openAny opens a secret with the first of keys that opens it.
func openAny(keys []tlsKey, context, sealed string) ([]byte, error) {
	for _, key := range keys {
		if plain, err := open(key, context, sealed); err == nil {
			return plain, nil
		}
	}
	return nil, errors.New(invalidSealedKey)
}

// challenge is one live HTTP-01 answer.
type challenge struct {
	host             string
	token            string
	keyAuthorization string
}

func compareChallenges(a, b challenge) int {
	return cmp.Or(strings.Compare(a.host, b.host), strings.Compare(a.token, b.token), strings.Compare(a.keyAuthorization, b.keyAuthorization))
}

func base64url(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// parseChallenges keeps only well-formed answers: RFC 8555 tokens and key
// authorizations are `token.thumbprint` in base64url.
func parseChallenges(rows []corrosion.Row) []challenge {
	var challenges []challenge
	for _, row := range rows {
		name, ok := row.Str(0)
		if !ok || !validIngressHost(name) {
			continue
		}
		token, ok := row.Str(1)
		if !ok || !base64url(token) {
			continue
		}
		keyAuthorization, ok := row.Str(2)
		if !ok {
			continue
		}
		answered, thumbprint, found := strings.Cut(keyAuthorization, ".")
		if !found || answered != token || !base64url(thumbprint) {
			continue
		}
		challenges = append(challenges, challenge{host: name, token: token, keyAuthorization: keyAuthorization})
	}
	return challenges
}

// storedCertificate is one tls_certificates row that carries a certificate.
type storedCertificate struct {
	host           string
	certificatePEM string
	keySealed      string
}

func parseCertificates(rows []corrosion.Row) []storedCertificate {
	var certificates []storedCertificate
	for _, row := range rows {
		name, ok1 := row.Str(0)
		certificatePEM, ok2 := row.Str(1)
		keySealed, ok3 := row.Str(2)
		if ok1 && ok2 && ok3 {
			certificates = append(certificates, storedCertificate{host: name, certificatePEM: certificatePEM, keySealed: keySealed})
		}
	}
	return certificates
}

// loadedCertificate is a certificate on disk that Caddy loads.
type loadedCertificate struct {
	host            string
	certificateFile string
	keyFile         string
	// fingerprint changes with the certificate, so a renewal changes the
	// Caddy JSON and Caddy reloads the files.
	fingerprint string
}

func compareLoaded(a, b loadedCertificate) int {
	return cmp.Or(strings.Compare(a.host, b.host), strings.Compare(a.certificateFile, b.certificateFile),
		strings.Compare(a.keyFile, b.keyFile), strings.Compare(a.fingerprint, b.fingerprint))
}

// leafCertificate parses the first certificate of a PEM chain.
func leafCertificate(certificatePEM string) (*x509.Certificate, bool) {
	chain, err := trust.PEMCertificates(certificatePEM)
	if err != nil || len(chain) == 0 {
		return nil, false
	}
	leaf, err := x509.ParseCertificate(chain[0])
	return leaf, err == nil
}

// privateKeyPEM is the first PKCS#1, PKCS#8 or SEC1 private key section of
// data, re-encoded alone.
func privateKeyPEM(data []byte) ([]byte, bool) {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, false
		}
		switch block.Type {
		case "RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY":
			return pem.EncodeToMemory(block), true
		}
		data = rest
	}
}

// usableKey returns the private key PEM of stored when its chain is valid
// at now, names its host and matches the key. Caddy refuses a whole
// configuration for one bad pair, so a bad row must only lose its own host.
func usableKey(keys []tlsKey, stored storedCertificate, now int64) ([]byte, error) {
	chain, err := trust.PEMCertificates(stored.certificatePEM)
	if err != nil {
		return nil, errors.New("The certificate is not valid PEM.")
	}
	if len(chain) == 0 {
		return nil, errors.New("The certificate is empty.")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, errors.New("The certificate cannot be parsed.")
	}
	if leaf.NotBefore.Unix() > now || leaf.NotAfter.Unix() <= now {
		return nil, errors.New("The certificate is not valid now.")
	}
	if !slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(name, stored.host) }) {
		return nil, errors.New("The certificate does not name its host.")
	}
	private, err := openAny(keys, stored.host, stored.keySealed)
	if err != nil {
		return nil, err
	}
	keyPEM, ok := privateKeyPEM(private)
	if !ok {
		return nil, errors.New("The certificate key is not valid PEM.")
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0]})
	if _, err := tls.X509KeyPair(leafPEM, keyPEM); err != nil {
		return nil, errors.New("The certificate does not match its key.")
	}
	return private, nil
}

// ingressOwner is the UID and GID of the Caddy service user.
func ingressOwner() (int, int, error) {
	id := func(flag string) (int, error) {
		output, err := exec.Command("id", flag, ingressUser).Output()
		if err == nil {
			if value, err := strconv.ParseUint(strings.TrimSpace(host.Lossy(output)), 10, 32); err == nil {
				return int(value), nil
			}
		}
		return 0, errors.New("The Coolify ingress service user is missing.")
	}
	uid, err := id("-u")
	if err != nil {
		return 0, 0, err
	}
	gid, err := id("-g")
	return uid, gid, err
}

func fileStem(name string) string { return host.Hash([]byte(name))[:32] }

// writeCertificates writes the usable certificates of the routed hosts for
// Caddy and returns them. Unusable rows are skipped. Files of other hosts
// stay until removeStale runs, after Caddy dropped them.
func writeCertificates(root string, keys []tlsKey, stored []storedCertificate, hosts map[string]bool, now int64) ([]loadedCertificate, error) {
	type usable struct {
		certificate storedCertificate
		privatePEM  []byte
	}
	var found []usable
	for _, certificate := range stored {
		if !hosts[certificate.host] {
			continue
		}
		private, err := usableKey(keys, certificate, now)
		if err != nil {
			slog.Debug("skipped an ingress certificate", "host", certificate.host, "error", err)
			continue
		}
		found = append(found, usable{certificate, private})
	}
	if len(found) == 0 {
		return nil, nil
	}
	directory := filepath.Join(root, certificatesDir)
	uid, gid, hasOwner := 0, 0, false
	if isHostRoot(root) {
		var err error
		if uid, gid, err = ingressOwner(); err != nil {
			return nil, err
		}
		hasOwner = true
	}
	setOwner := func(path string, mode os.FileMode) error {
		if os.Chmod(path, mode) != nil {
			return errors.New("The ingress certificate permissions could not be set.")
		}
		if hasOwner && os.Chown(path, uid, gid) != nil {
			return errors.New("The ingress certificate owner could not be set.")
		}
		return nil
	}
	if os.MkdirAll(directory, 0o777) != nil {
		return nil, errors.New("The ingress certificate directory could not be created.")
	}
	if err := setOwner(directory, 0o700); err != nil {
		return nil, err
	}
	loaded := make([]loadedCertificate, 0, len(found))
	for _, item := range found {
		stem := fileStem(item.certificate.host)
		files := [2]struct {
			name     string
			contents []byte
		}{
			{stem + ".crt", []byte(item.certificate.certificatePEM)},
			{stem + ".key", item.privatePEM},
		}
		for _, file := range files {
			path := filepath.Join(directory, file.name)
			if _, err := host.WriteIfChanged(path, file.contents, 0o600); err != nil {
				return nil, err
			}
			if err := setOwner(path, 0o600); err != nil {
				return nil, err
			}
		}
		loaded = append(loaded, loadedCertificate{
			host:            item.certificate.host,
			certificateFile: filepath.Join("/", certificatesDir, files[0].name),
			keyFile:         filepath.Join("/", certificatesDir, files[1].name),
			fingerprint:     host.Hash([]byte(item.certificate.certificatePEM))[:16],
		})
	}
	slices.SortFunc(loaded, compareLoaded)
	return loaded, nil
}

// removeStale removes certificate files that the loaded configuration does
// not use.
func removeStale(root string, loaded []loadedCertificate) error {
	directory := filepath.Join(root, certificatesDir)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil
	}
	keep := map[string]bool{}
	for _, certificate := range loaded {
		keep[filepath.Base(certificate.certificateFile)] = true
		keep[filepath.Base(certificate.keyFile)] = true
	}
	for _, entry := range entries {
		if !keep[entry.Name()] {
			if err := removeTLSFile(filepath.Join(directory, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

const issuerStatusesSQL = "SELECT host, status, not_after, error, next_attempt_at FROM tls_certificates ORDER BY host LIMIT 10000"

// issuerStatuses is the certificate state of every host when this Node is
// the issuer. It is empty on other Nodes and when Corrosion cannot answer.
func issuerStatuses(root string) []*controlv1.IngressCertificateStatus {
	if _, ok := readIssuer(root); !ok {
		return nil
	}
	identity, err := corrosion.ReadIdentity(root)
	if err != nil || identity == nil {
		return nil
	}
	rows, err := corrosion.Query(identity.OwnerNodeIP, issuerStatusesSQL)
	if err != nil {
		return nil
	}
	var statuses []*controlv1.IngressCertificateStatus
	for _, row := range rows {
		name, ok1 := row.Str(0)
		status, ok2 := row.Str(1)
		notAfter, ok3 := row.I64(2)
		message, ok4 := row.Str(3)
		nextAttemptAt, ok5 := row.I64(4)
		if ok1 && ok2 && ok3 && ok4 && ok5 {
			statuses = append(statuses, &controlv1.IngressCertificateStatus{
				Host:          name,
				Status:        status,
				NotAfter:      notAfter,
				Error:         message,
				NextAttemptAt: nextAttemptAt,
			})
		}
	}
	return statuses
}
