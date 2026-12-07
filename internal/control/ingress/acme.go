package ingress

// The certificate issuer: on the one ingress Node that Coolify marks as the
// issuer, it orders and renews a certificate for every routed host with ACME
// HTTP-01, and stores it in Corrosion for every ingress Node to serve.
//
// One issuer per cluster replaces a distributed lock. Before the CA
// validates a challenge, the issuer checks that every ingress Node already
// serves it, so Corrosion replication cannot fail a validation. A host whose
// DNS does not point to an ingress Node is not ordered, which protects the
// CA's failed validation limit. Renewals keep running while Coolify is
// unavailable.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/trust"
)

const (
	issuerTick = 60 * time.Second
	// maxOrdersPerTick keeps a large cluster below the CA's order rate
	// limits while it ramps up.
	maxOrdersPerTick  = 5
	orderTimeout      = 300 * time.Second
	pollTimeout       = 120 * time.Second
	challengeTTL      = 900
	selfCheckAttempts = 30
	selfCheckInterval = 2 * time.Second
	dnsRetrySeconds   = 600
	minBackoffSeconds = 3_600
	maxBackoffSeconds = 86_400
	// orphanGraceSeconds keeps the certificate of a host without a route, so
	// a domain that comes back soon needs no new order.
	orphanGraceSeconds = 7 * 86_400
	maxErrorLength     = 500

	statesQuerySQL = "SELECT host, certificate_pem, status, next_attempt_at, updated_at FROM tls_certificates ORDER BY host"
)

// certificateState is one tls_certificates row as the issuer plans with it.
type certificateState struct {
	host           string
	certificatePEM string
	status         string
	nextAttemptAt  int64
	updatedAt      int64
}

func parseStates(rows []corrosion.Row) []certificateState {
	var states []certificateState
	for _, row := range rows {
		name, ok1 := row.Str(0)
		certificatePEM, ok2 := row.Str(1)
		status, ok3 := row.Str(2)
		nextAttemptAt, ok4 := row.I64(3)
		updatedAt, ok5 := row.I64(4)
		if ok1 && ok2 && ok3 && ok4 && ok5 {
			states = append(states, certificateState{name, certificatePEM, status, nextAttemptAt, updatedAt})
		}
	}
	return states
}

// renewalDue reports whether a certificate must be renewed: in the last
// third of its lifetime, or unreadable.
func renewalDue(certificatePEM string, now int64) bool {
	leaf, ok := leafCertificate(certificatePEM)
	if !ok {
		return true
	}
	notBefore, notAfter := leaf.NotBefore.Unix(), leaf.NotAfter.Unix()
	return notAfter-now < (notAfter-notBefore)/3
}

func notAfter(certificatePEM string) int64 {
	if leaf, ok := leafCertificate(certificatePEM); ok {
		return leaf.NotAfter.Unix()
	}
	return 0
}

// tickPlan is what one tick does: the hosts to order now, and the
// bookkeeping writes for certificates of hosts that lost their route.
type tickPlan struct {
	order        []string
	housekeeping []corrosion.Statement
}

// plan orders a routed host after its next_attempt_at when it has no
// certificate, its certificate needs renewal, or its row is not issued. A
// failed renewal keeps its certificate and retries after its backoff, and a
// row that a key rotation sealed again is pending and gets a new
// certificate. An orphaned row is set back to issued in the same tick.
// hosts must be sorted.
func plan(hosts []string, states []certificateState, now int64) tickPlan {
	byHost := map[string]certificateState{}
	for _, state := range states {
		byHost[state.host] = state
	}
	var p tickPlan
	routed := map[string]bool{}
	for _, name := range hosts {
		routed[name] = true
		state, known := byHost[name]
		due := !known || (state.nextAttemptAt <= now &&
			(state.certificatePEM == "" || (state.status != "issued" && state.status != "orphaned") ||
				renewalDue(state.certificatePEM, now)))
		if due && len(p.order) < maxOrdersPerTick {
			p.order = append(p.order, name)
		}
		if known && state.status == "orphaned" {
			p.housekeeping = append(p.housekeeping, corrosion.Statement{
				SQL:    "UPDATE tls_certificates SET status = CASE WHEN certificate_pem != '' THEN 'issued' ELSE 'pending' END, updated_at = ? WHERE host = ? AND status = 'orphaned'",
				Params: []any{now, name},
			})
		}
	}
	for _, state := range states {
		if routed[state.host] {
			continue
		}
		if state.status != "orphaned" {
			p.housekeeping = append(p.housekeeping, corrosion.Statement{
				SQL:    "UPDATE tls_certificates SET status = 'orphaned', updated_at = ? WHERE host = ?",
				Params: []any{now, state.host},
			})
		} else if state.updatedAt < now-orphanGraceSeconds {
			p.housekeeping = append(p.housekeeping, corrosion.Statement{
				SQL:    "DELETE FROM tls_certificates WHERE host = ? AND status = 'orphaned'",
				Params: []any{state.host},
			})
		}
	}
	p.housekeeping = append(p.housekeeping, corrosion.Statement{
		SQL:    "DELETE FROM acme_challenges WHERE expires_at < ?",
		Params: []any{now},
	})
	return p
}

// backoff is the next attempt after a failure: it doubles the previous
// wait, from one hour to one day.
func backoff(previous *certificateState, now int64) int64 {
	wait := int64(minBackoffSeconds)
	if previous != nil && previous.status == "failed" {
		wait = (previous.nextAttemptAt - previous.updatedAt) * 2
	}
	return now + min(max(wait, minBackoffSeconds), maxBackoffSeconds)
}

// issueError is a failed order. dns marks a host that does not resolve to
// an ingress Node.
type issueError struct {
	dns     bool
	message string
}

func (e *issueError) Error() string { return e.message }

func failed(message string) *issueError { return &issueError{message: message} }

func accountContext(directoryURL string) string { return "acme-account:" + directoryURL }

// resealed is sealed sealed again with current, when only previous opens it.
// It returns false when current opens it, or when no key does: such a row
// cannot be read and must not block the rotation.
func resealed(current, previous tlsKey, context, sealed string) (string, bool, error) {
	if _, err := open(current, context, sealed); err == nil {
		return "", false, nil
	}
	plain, err := open(previous, context, sealed)
	if err != nil {
		return "", false, nil
	}
	moved, err := seal(current, context, plain)
	return moved, err == nil, err
}

// resealPass seals every certificate key and ACME account that the previous
// key opens again with the current key, during a key rotation. The old
// sealed value is in each WHERE, so a row that changed meanwhile is not
// overwritten. A resealed certificate is set to pending, so plan orders a
// new one. When every write succeeded, it records the current key for
// Coolify.
func resealPass(root, owner string, current, previous tlsKey) error {
	now := host.UnixSeconds()
	var statements []corrosion.Statement
	text := func(row corrosion.Row, index int) string {
		value, _ := row.Str(index)
		return value
	}
	rows, err := corrosion.Query(owner, "SELECT host, key_sealed FROM tls_certificates WHERE key_sealed != ''")
	if err != nil {
		return err
	}
	for _, row := range rows {
		name, sealed := text(row, 0), text(row, 1)
		moved, ok, err := resealed(current, previous, name, sealed)
		if err != nil {
			return err
		}
		if ok {
			statements = append(statements, corrosion.Statement{
				SQL:    "UPDATE tls_certificates SET key_sealed = ?, status = 'pending', next_attempt_at = 0, updated_at = ? WHERE host = ? AND key_sealed = ?",
				Params: []any{moved, now, name, sealed},
			})
		}
	}
	rows, err = corrosion.Query(owner, "SELECT directory_url, credentials_sealed FROM acme_accounts WHERE credentials_sealed != ''")
	if err != nil {
		return err
	}
	for _, row := range rows {
		directoryURL, sealed := text(row, 0), text(row, 1)
		moved, ok, err := resealed(current, previous, accountContext(directoryURL), sealed)
		if err != nil {
			return err
		}
		if ok {
			statements = append(statements, corrosion.Statement{
				SQL:    "UPDATE acme_accounts SET credentials_sealed = ?, updated_at = ? WHERE directory_url = ? AND credentials_sealed = ?",
				Params: []any{moved, now, directoryURL, sealed},
			})
		}
	}
	if len(statements) > 0 {
		slog.Info("sealed ingress TLS rows with the new key", "rows", len(statements))
	}
	for chunk := range slices.Chunk(statements, 100) {
		if err := corrosion.PostTransaction(owner, chunk); err != nil {
			return err
		}
	}
	return writeSealedKeyID(root, current)
}

// acmeHTTPClient trusts the system roots, or only the configured test CA.
// Like the Rust client, it uses no proxy.
func acmeHTTPClient(root string, settings issuerSettings) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if settings.CustomCA {
		contents, err := os.ReadFile(filepath.Join(root, acmeCAFile))
		if err != nil {
			return nil, fmt.Errorf("The ACME CA certificate could not be loaded: %v", err)
		}
		certificates, err := trust.PEMCertificates(string(contents))
		if err == nil && len(certificates) == 0 {
			err = errors.New("no certificates found")
		}
		if err != nil {
			return nil, fmt.Errorf("The ACME CA certificate could not be loaded: %v", err)
		}
		pool := x509.NewCertPool()
		for _, der := range certificates {
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("The ACME CA certificate could not be loaded: %v", err)
			}
			pool.AddCert(certificate)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport}, nil
}

// accountCredentials is the stored ACME account, in the JSON form of
// instant-acme's AccountCredentials: the account URL, the base64url PKCS#8
// DER of its P-256 key, and the directory URL.
type accountCredentials struct {
	ID        string  `json:"id"`
	KeyPKCS8  string  `json:"key_pkcs8"`
	Directory *string `json:"directory"`
}

func (c accountCredentials) encode() []byte {
	out := []byte(`{"id":`)
	out = appendString(out, c.ID)
	out = append(out, `,"key_pkcs8":`...)
	out = appendString(out, c.KeyPKCS8)
	out = append(out, `,"directory":`...)
	if c.Directory == nil {
		out = append(out, "null"...)
	} else {
		out = appendString(out, *c.Directory)
	}
	return append(out, '}')
}

func decodeCredentials(plain []byte) (accountCredentials, []byte, error) {
	invalid := errors.New("The stored ACME account is invalid.")
	var raw struct {
		ID        *string `json:"id"`
		KeyPKCS8  *string `json:"key_pkcs8"`
		Directory *string `json:"directory"`
	}
	if json.Unmarshal(plain, &raw) != nil || raw.ID == nil || raw.KeyPKCS8 == nil {
		return accountCredentials{}, nil, invalid
	}
	der, err := base64.RawURLEncoding.Strict().DecodeString(*raw.KeyPKCS8)
	if err != nil {
		return accountCredentials{}, nil, invalid
	}
	return accountCredentials{ID: *raw.ID, KeyPKCS8: *raw.KeyPKCS8, Directory: raw.Directory}, der, nil
}

// restoreAccount is the ACME client of stored credentials.
func restoreAccount(ctx context.Context, httpClient *http.Client, credentials accountCredentials, der []byte) (*acme.Client, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("invalid key bytes")
	}
	if credentials.Directory == nil {
		return nil, errors.New("missing data: no server URLs found")
	}
	client := &acme.Client{Key: key, HTTPClient: httpClient, DirectoryURL: *credentials.Directory, KID: acme.KeyID(credentials.ID)}
	if _, err := client.Discover(ctx); err != nil {
		return nil, err
	}
	return client, nil
}

// account is the ACME account for the directory: from Corrosion, or
// registered once and stored there, so a new issuer keeps the same account.
// keys holds the current key first, then the previous key during a
// rotation.
func account(ctx context.Context, root, owner string, keys []tlsKey, settings issuerSettings) (*acme.Client, error) {
	directoryURL := settings.DirectoryURL
	rows, err := corrosion.Query(owner, "SELECT directory_url, credentials_sealed FROM acme_accounts")
	if err != nil {
		return nil, err
	}
	var stored *string
	for _, row := range rows {
		if url, ok := row.Str(0); ok && url == directoryURL {
			if sealed, ok := row.Str(1); ok {
				stored = &sealed
				break
			}
		}
	}
	sealContext := accountContext(directoryURL)
	if stored != nil {
		plain, err := openAny(keys, sealContext, *stored)
		if err != nil {
			return nil, err
		}
		credentials, der, err := decodeCredentials(plain)
		if err != nil {
			return nil, err
		}
		httpClient, err := acmeHTTPClient(root, settings)
		if err != nil {
			return nil, err
		}
		client, err := restoreAccount(ctx, httpClient, credentials, der)
		if err != nil {
			return nil, fmt.Errorf("The ACME account could not be restored: %s", acmeErrorText(err))
		}
		return client, nil
	}
	httpClient, err := acmeHTTPClient(root, settings)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("The ACME account could not be registered: cryptographic operation failed")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("The ACME account could not be registered: cryptographic operation failed")
	}
	client := &acme.Client{Key: key, HTTPClient: httpClient, DirectoryURL: directoryURL}
	registered, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil {
		return nil, fmt.Errorf("The ACME account could not be registered: %s", acmeErrorText(err))
	}
	credentials := accountCredentials{ID: registered.URI, KeyPKCS8: base64.RawURLEncoding.EncodeToString(der), Directory: &directoryURL}
	sealed, err := seal(keys[0], sealContext, credentials.encode())
	if err != nil {
		return nil, err
	}
	if err := corrosion.PostTransaction(owner, []corrosion.Statement{{
		SQL:    "INSERT INTO acme_accounts (directory_url, credentials_sealed, updated_at) VALUES (?, ?, ?) ON CONFLICT (directory_url) DO UPDATE SET credentials_sealed = excluded.credentials_sealed, updated_at = excluded.updated_at",
		Params: []any{directoryURL, sealed, host.UnixSeconds()},
	}}); err != nil {
		return nil, err
	}
	slog.Info("registered an ACME account", "directory_url", directoryURL)
	return client, nil
}

// acmeErrorText formats an ACME failure the way instant-acme does, so the
// error a user sees in Coolify keeps its form.
func acmeErrorText(err error) string {
	var problem *acme.Error
	var orderErr *acme.OrderError
	switch {
	case errors.As(err, &orderErr):
		if orderErr.Problem != nil {
			return problemText(orderErr.Problem)
		}
		return "missing data: invalid order state"
	case errors.As(err, &problem):
		return problemText(problem)
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out waiting for an order update"
	}
	return err.Error()
}

func problemText(problem *acme.Error) string {
	var b strings.Builder
	b.WriteString("API error")
	if problem.Detail != "" {
		b.WriteString(": " + problem.Detail)
	}
	if problem.ProblemType != "" {
		b.WriteString(" (" + problem.ProblemType + ")")
	}
	if count := len(problem.Subproblems); count > 0 {
		fmt.Fprintf(&b, ": %d subproblems: ", count)
		for i, sub := range problem.Subproblems {
			if sub.Identifier != nil {
				fmt.Fprintf(&b, `for "%s"`, sub.Identifier.Value)
			}
			if sub.Detail != "" {
				b.WriteString(": " + sub.Detail)
			}
			if sub.Type != "" {
				b.WriteString(" (" + sub.Type + ")")
			}
			if i != count-1 {
				b.WriteString(", ")
			}
		}
	}
	return b.String()
}

// checkDNS returns the public addresses of ingress Nodes that name resolves
// to: the ones the CA validates through. It fails when there is none.
func checkDNS(ctx context.Context, name string, ingress []netip.Addr) ([]netip.Addr, error) {
	resolved, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	var found, targets []netip.Addr
	for _, address := range resolved {
		address = address.Unmap()
		found = append(found, address)
		if slices.Contains(ingress, address) {
			targets = append(targets, address)
		}
	}
	slices.SortFunc(targets, netip.Addr.Compare)
	targets = slices.Compact(targets)
	if len(targets) > 0 {
		return targets, nil
	}
	list := "no address"
	if len(found) > 0 {
		texts := make([]string, len(found))
		for i, address := range found {
			texts[i] = address.String()
		}
		list = strings.Join(texts, ", ")
	}
	return nil, &issueError{dns: true, message: fmt.Sprintf("%s resolves to %s, not to an ingress server.", name, list)}
}

// selfCheck waits until every ingress Node that the host resolves to serves
// the challenge answer on its public address, the path the CA uses. An
// ingress Node that DNS does not point to cannot fail a validation, so an
// offline one does not block orders. The cluster firewall drops port 80 over
// WireGuard, so the check does not use it.
func selfCheck(ctx context.Context, name, token, keyAuthorization string, ingress []netip.Addr) error {
	url := fmt.Sprintf("http://%s/.well-known/acme-challenge/%s", name, token)
	for _, publicIP := range ingress {
		address := netip.AddrPortFrom(publicIP, 80).String()
		dialer := &net.Dialer{}
		client := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, address)
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Timeout:       3 * time.Second,
		}
		served := false
		for range selfCheckAttempts {
			if servesAnswer(ctx, client, url, keyAuthorization) {
				served = true
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(selfCheckInterval):
			}
		}
		client.CloseIdleConnections()
		if !served {
			return failed(fmt.Sprintf("The ingress server %s does not serve the challenge for %s.", publicIP, name))
		}
	}
	return nil
}

func servesAnswer(ctx context.Context, client *http.Client, url, keyAuthorization string) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return err == nil && response.StatusCode >= 200 && response.StatusCode < 300 && host.Lossy(body) == keyAuthorization
}

// debugStatus is the Rust Debug name of an ACME status, like "Invalid".
func debugStatus(status string) string {
	if status == "" {
		return status
	}
	return strings.ToUpper(status[:1]) + status[1:]
}

// issue orders one certificate and returns the certificate chain and the
// private key PEM.
func issue(ctx context.Context, client *acme.Client, owner, name string, ingress []netip.Addr) (string, string, error) {
	targets, err := checkDNS(ctx, name, ingress)
	if err != nil {
		return "", "", err
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return "", "", failed(acmeErrorText(err))
	}
	for _, authorizationURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authorizationURL)
		if err != nil {
			return "", "", failed(acmeErrorText(err))
		}
		switch authorization.Status {
		case acme.StatusValid:
			continue
		case acme.StatusPending:
		default:
			return "", "", failed(fmt.Sprintf("The CA reports the authorization as %s.", debugStatus(authorization.Status)))
		}
		index := slices.IndexFunc(authorization.Challenges, func(c *acme.Challenge) bool { return c.Type == "http-01" })
		if index < 0 {
			return "", "", failed("The CA offers no HTTP-01 challenge.")
		}
		challenge := authorization.Challenges[index]
		keyAuthorization, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return "", "", failed(acmeErrorText(err))
		}
		if err := corrosion.PostTransaction(owner, []corrosion.Statement{{
			SQL:    "INSERT INTO acme_challenges (token, host, key_authorization, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT (token) DO UPDATE SET host = excluded.host, key_authorization = excluded.key_authorization, expires_at = excluded.expires_at",
			Params: []any{challenge.Token, name, keyAuthorization, host.UnixSeconds() + challengeTTL},
		}}); err != nil {
			return "", "", failed(err.Error())
		}
		if err := selfCheck(ctx, name, challenge.Token, keyAuthorization, targets); err != nil {
			return "", "", err
		}
		accepted, err := client.Accept(ctx, challenge)
		if err == nil && accepted.Error != nil {
			err = accepted.Error
		}
		if err != nil {
			return "", "", failed(acmeErrorText(err))
		}
	}
	ready, err := pollReady(ctx, client, order.URI)
	if err != nil {
		return "", "", failed(acmeErrorText(err))
	}
	if ready.Status != acme.StatusReady {
		problem := debugStatus(ready.Status)
		if ready.Error != nil && ready.Error.Detail != "" {
			problem = ready.Error.Detail
		}
		return "", "", failed(fmt.Sprintf("The CA did not validate %s: %s", name, problem))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", failed("cryptographic operation failed")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, key)
	if err != nil {
		return "", "", failed(err.Error())
	}
	finalizeCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	chain, _, err := client.CreateCertFromOrder(finalizeCtx, ready, csr, true)
	if err != nil {
		return "", "", failed(acmeErrorText(err))
	}
	var certificatePEM bytes.Buffer
	for _, der := range chain {
		_ = pem.Encode(&certificatePEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", failed("cryptographic operation failed")
	}
	return certificatePEM.String(), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

// pollReady polls the order like instant-acme's poll_ready with a two
// minute RetryPolicy: a wait of 250 ms that doubles before each poll, until
// the order is ready or invalid.
func pollReady(ctx context.Context, client *acme.Client, orderURL string) (*acme.Order, error) {
	deadline := time.Now().Add(pollTimeout)
	delay := 250 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
		if time.Now().Add(delay).After(deadline) {
			return nil, context.DeadlineExceeded
		}
		order, err := client.GetOrder(ctx, orderURL)
		if err != nil {
			return nil, err
		}
		if order.Error != nil {
			return nil, order.Error
		}
		if order.Status == acme.StatusReady || order.Status == acme.StatusInvalid {
			return order, nil
		}
	}
}

// resultRow is the certificate row after one order: the new certificate,
// or the failure and the next attempt. A failure keeps the stored
// certificate.
func resultRow(key tlsKey, name, certificatePEM, privateKeyPEM string, outcome error, previous *certificateState, now int64) (corrosion.Statement, error) {
	if outcome == nil {
		sealed, err := seal(key, name, []byte(privateKeyPEM))
		if err != nil {
			return corrosion.Statement{}, err
		}
		return corrosion.Statement{
			SQL:    "INSERT INTO tls_certificates (host, certificate_pem, key_sealed, not_after, status, error, next_attempt_at, updated_at) VALUES (?, ?, ?, ?, 'issued', '', 0, ?) ON CONFLICT (host) DO UPDATE SET certificate_pem = excluded.certificate_pem, key_sealed = excluded.key_sealed, not_after = excluded.not_after, status = excluded.status, error = excluded.error, next_attempt_at = excluded.next_attempt_at, updated_at = excluded.updated_at",
			Params: []any{name, certificatePEM, sealed, notAfter(certificatePEM), now},
		}, nil
	}
	status, nextAttemptAt := "failed", backoff(previous, now)
	var issueErr *issueError
	if errors.As(outcome, &issueErr) && issueErr.dns {
		status, nextAttemptAt = "dns_mismatch", now+dnsRetrySeconds
	}
	return corrosion.Statement{
		SQL:    "INSERT INTO tls_certificates (host, status, error, next_attempt_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (host) DO UPDATE SET status = excluded.status, error = excluded.error, next_attempt_at = excluded.next_attempt_at, updated_at = excluded.updated_at",
		Params: []any{name, status, host.TruncateChars(outcome.Error(), maxErrorLength), nextAttemptAt, now},
	}, nil
}

// issuerState keeps the account in use between ticks, for one directory.
type issuerState struct {
	directoryURL string
	client       *acme.Client
}

func tick(ctx context.Context, root string, state *issuerState) error {
	settings, ok := readIssuer(root)
	if !ok {
		*state = issuerState{}
		return nil
	}
	keys := readKeys(root)
	if len(keys) == 0 {
		return nil
	}
	identity, err := corrosion.ReadIdentity(root)
	if err != nil || identity == nil {
		return err
	}
	owner := identity.OwnerNodeIP
	if len(keys) == 2 {
		if err := resealPass(root, owner, keys[0], keys[1]); err != nil {
			return err
		}
	}
	routes, err := readStoredRoutes(owner)
	if err != nil {
		return err
	}
	var hosts []string
	for _, route := range routes.routes {
		if !route.httpOnly {
			hosts = append(hosts, route.host)
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	rows, err := corrosion.Query(owner, statesQuerySQL)
	if err != nil {
		return err
	}
	states := parseStates(rows)
	p := plan(hosts, states, host.UnixSeconds())
	if err := corrosion.PostTransaction(owner, p.housekeeping); err != nil {
		return err
	}
	if len(p.order) == 0 {
		return nil
	}
	if state.client == nil || state.directoryURL != settings.DirectoryURL {
		client, err := account(ctx, root, owner, keys, settings)
		if err != nil {
			return err
		}
		*state = issuerState{directoryURL: settings.DirectoryURL, client: client}
	}
	var ingress []netip.Addr
	for _, text := range settings.PublicIPs {
		if address, ok := parseIP(text); ok {
			ingress = append(ingress, address)
		}
	}
	for _, name := range p.order {
		orderCtx, cancel := context.WithTimeout(ctx, orderTimeout)
		certificatePEM, privateKeyPEM, outcome := issue(orderCtx, state.client, owner, name, ingress)
		cancel()
		// Shutdown aborts the order without recording it, like the Rust task.
		if err := ctx.Err(); err != nil {
			return err
		}
		if outcome != nil && errors.Is(orderCtx.Err(), context.DeadlineExceeded) {
			outcome = failed("The order timed out.")
		}
		var issueErr *issueError
		switch {
		case outcome == nil:
			slog.Info("issued an ingress certificate", "host", name)
		case errors.As(outcome, &issueErr) && issueErr.dns:
			slog.Info("skipped an ingress certificate", "host", name, "error", outcome)
		default:
			slog.Warn("could not issue an ingress certificate", "host", name, "error", outcome)
		}
		var previous *certificateState
		if index := slices.IndexFunc(states, func(s certificateState) bool { return s.host == name }); index >= 0 {
			previous = &states[index]
		}
		row, err := resultRow(keys[0], name, certificatePEM, privateKeyPEM, outcome, previous, host.UnixSeconds())
		if err != nil {
			return err
		}
		if err := corrosion.PostTransaction(owner, []corrosion.Statement{
			row,
			{SQL: "DELETE FROM acme_challenges WHERE host = ?", Params: []any{name}},
		}); err != nil {
			return err
		}
	}
	return nil
}

// runIssuer runs the issuer every issuerTick until ctx ends. It does
// nothing on Nodes that are not the issuer.
func runIssuer(ctx context.Context, root string) {
	ticker := time.NewTicker(issuerTick)
	defer ticker.Stop()
	var state issuerState
	lastError := ""
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		err := tick(ctx, root, &state)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err == nil:
			if lastError != "" {
				slog.Info("the certificate issuer recovered")
			}
			lastError = ""
		default:
			if lastError != err.Error() {
				slog.Warn("the certificate issuer could not run", "error", err)
			}
			lastError = err.Error()
		}
	}
}
