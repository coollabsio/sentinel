package ingress

// The certificate issuer: on the one ingress Node that Coolify marks as the
// issuer, CertMagic orders and renews a certificate for every routed host
// with ACME HTTP-01, and stores it in Corrosion for every ingress Node to
// serve (decision 0049). CertMagic decides when to renew (with ACME renewal
// information), retries failed orders, and talks to the CA. Its storage is
// corrosionStorage.
//
// These parts stay ours. One issuer per cluster replaces a distributed lock.
// A host whose DNS does not point to an ingress Node is not given to
// CertMagic, and an order or renewal of such a host stops before it reaches
// the CA, which protects the CA's failed validation limit. Before the CA
// validates a challenge, the storage checks that every ingress Node already
// serves it, so Corrosion replication cannot fail a validation. A key
// rotation seals every row again and gives the resealed hosts new
// certificates. The status of each host is in tls_certificates for Coolify.
// Renewals keep running while Coolify is unavailable.

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/coollabsio/sentinel/internal/control/corrosion"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/trust"
)

const (
	issuerTick          = 60 * time.Second
	issuerCheckInterval = 5 * time.Second
	// maxOrdersPerTick is how many hosts without a certificate the issuer
	// gives to CertMagic in one tick. It keeps a large cluster below the
	// CA's order rate limits while it ramps up.
	maxOrdersPerTick  = 5
	challengeTTL      = 900
	selfCheckAttempts = 30
	selfCheckInterval = 2 * time.Second
	// A host that does not resolve to an ingress Node is checked again
	// after dnsRetryMinSeconds, then after twice the previous wait, up to
	// dnsRetryMaxSeconds. Coolify often creates the DNS record a few
	// seconds before the route, so the first retry comes soon.
	dnsRetryMinSeconds = 30
	dnsRetryMaxSeconds = 600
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

func notAfter(certificatePEM string) int64 {
	if leaf, ok := leafCertificate(certificatePEM); ok {
		return leaf.NotAfter.Unix()
	}
	return 0
}

// tickPlan is what one tick does besides giving hosts to CertMagic: the
// routed hosts whose resealed certificate must be replaced, and the
// bookkeeping writes for certificates of hosts that lost their route.
type tickPlan struct {
	replace      []string
	housekeeping []corrosion.Statement
}

// plan replaces the certificate of a routed host whose row a key rotation
// set to pending. An orphaned row is set back to issued when its host has a
// route again, and deleted after orphanGraceSeconds without one. hosts must
// be sorted.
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
		if known && state.status == "pending" && state.certificatePEM != "" {
			p.replace = append(p.replace, name)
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

// issueError is a failed order. dns marks a host that does not resolve to
// an ingress Node.
type issueError struct {
	dns     bool
	message string
}

func (e *issueError) Error() string { return e.message }

func failed(message string) *issueError { return &issueError{message: message} }

// failureRow records a failed order or a DNS mismatch of a host, and keeps
// its certificate.
func failureRow(name, status, message string, nextAttemptAt, now int64) corrosion.Statement {
	return corrosion.Statement{
		SQL:    "INSERT INTO tls_certificates (host, status, error, next_attempt_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (host) DO UPDATE SET status = excluded.status, error = excluded.error, next_attempt_at = excluded.next_attempt_at, updated_at = excluded.updated_at",
		Params: []any{name, status, host.TruncateChars(message, maxErrorLength), nextAttemptAt, now},
	}
}

// dnsRetryAt is when a host that failed the DNS check is checked again.
func dnsRetryAt(state certificateState, known bool, now int64) int64 {
	wait := int64(dnsRetryMinSeconds)
	if known && state.status == "dns_mismatch" {
		wait = min(max(2*(state.nextAttemptAt-state.updatedAt), dnsRetryMinSeconds), dnsRetryMaxSeconds)
	}
	return now + wait
}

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

// trustedRoots is nil for the system roots, or only the configured test CA.
func trustedRoots(root string, settings issuerSettings) (*x509.CertPool, error) {
	if !settings.CustomCA {
		return nil, nil
	}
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
	return pool, nil
}

// renewCheckInterval is how often CertMagic checks for certificates to
// renew. Tests shorten it.
var renewCheckInterval = certmagic.DefaultRenewCheckInterval

// managedHost is a host that CertMagic manages.
type managedHost struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// certIssuer is CertMagic for one set of issuer settings.
type certIssuer struct {
	// identity is the settings and the CA file it was built for.
	identity string
	storage  *corrosionStorage
	cache    *certmagic.Cache
	config   *certmagic.Config
	managed  map[string]managedHost

	mu sync.Mutex
	// replacing holds the hosts whose certificate is being replaced.
	replacing map[string]bool
	// orderTimes holds when the issuer started an order for a host without
	// a certificate, to limit new orders to maxOrdersPerTick in any
	// issuerTick. It is kept when the issuer is rebuilt for new settings.
	orderTimes []int64
}

func issuerIdentity(root string, settings issuerSettings) string {
	identity := string(settings.encode())
	if settings.CustomCA {
		contents, _ := os.ReadFile(filepath.Join(root, acmeCAFile))
		identity += "\n" + string(contents)
	}
	return identity
}

func newCertIssuer(root string, settings issuerSettings) (*certIssuer, error) {
	roots, err := trustedRoots(root, settings)
	if err != nil {
		return nil, err
	}
	// Let's Encrypt retries go to its staging CA first, which protects the
	// rate limits of the production CA.
	testCA := ""
	if settings.DirectoryURL == certmagic.LetsEncryptProductionCA {
		testCA = certmagic.LetsEncryptStagingCA
	}
	logger := zap.New(slogCore{})
	c := &certIssuer{
		identity:  issuerIdentity(root, settings),
		storage:   newCorrosionStorage(settings.DirectoryURL, testCA),
		managed:   map[string]managedHost{},
		replacing: map[string]bool{},
	}
	c.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert:   func(certmagic.Certificate) (*certmagic.Config, error) { return c.config, nil },
		RenewCheckInterval: renewCheckInterval,
		Logger:             logger,
	})
	c.config = certmagic.New(c.cache, certmagic.Config{
		Storage:             c.storage,
		Logger:              logger,
		OnEvent:             c.onEvent,
		DisableStorageCheck: true,
		OCSP:                certmagic.OCSPConfig{DisableStapling: true},
	})
	issuer := certmagic.NewACMEIssuer(c.config, certmagic.ACMEIssuer{
		CA:                      settings.DirectoryURL,
		TestCA:                  testCA,
		Agreed:                  true,
		DisableTLSALPNChallenge: true,
		// Caddy serves port 80 on every ingress Node, and the answers come
		// from acme_challenges. CertMagic's own challenge server only finds
		// the port in use.
		ListenHost:   "127.0.0.1",
		TrustedRoots: roots,
		Logger:       logger,
		HTTPProxy:    func(*http.Request) (*url.URL, error) { return nil, nil },
	})
	c.config.Issuers = []certmagic.Issuer{issuer}
	return c, nil
}

func (c *certIssuer) stop() {
	for _, managed := range c.managed {
		managed.cancel()
	}
	c.cache.Stop()
}

// onEvent stops an order of a host that does not resolve to an ingress Node
// before it reaches the CA, and records the status of each order.
func (c *certIssuer) onEvent(ctx context.Context, event string, data map[string]any) error {
	name, _ := data["identifier"].(string)
	if name == "" {
		return nil
	}
	owner, _, ingress := c.storage.state()
	switch event {
	case "cert_obtaining":
		if _, err := checkDNS(ctx, name, ingress); err != nil {
			slog.Info("skipped an ingress certificate", "host", name, "error", err)
			now := host.UnixSeconds()
			if writeErr := corrosion.PostTransaction(owner, []corrosion.Statement{failureRow(name, "dns_mismatch", err.Error(), now+dnsRetryMinSeconds, now)}); writeErr != nil {
				slog.Warn("could not record an ingress certificate status", "host", name, "error", writeErr)
			}
			return err
		}
	case "cert_failed":
		message := "The order failed."
		if err, ok := data["error"].(error); ok {
			message = err.Error()
		}
		slog.Warn("could not issue an ingress certificate", "host", name, "error", message)
		if err := corrosion.PostTransaction(owner, []corrosion.Statement{failureRow(name, "failed", message, 0, host.UnixSeconds())}); err != nil {
			slog.Warn("could not record an ingress certificate status", "host", name, "error", err)
		}
	case "cert_obtained":
		slog.Info("issued an ingress certificate", "host", name)
	}
	return nil
}

// manage gives CertMagic the routed hosts that resolve to an ingress Node,
// and takes back the hosts that lost their route.
func (c *certIssuer) manage(ctx context.Context, owner string, hosts []string, states []certificateState, ingress []netip.Addr, now int64) error {
	routed := map[string]bool{}
	for _, name := range hosts {
		routed[name] = true
	}
	for name, managed := range c.managed {
		if !routed[name] {
			managed.cancel()
			c.cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: name}})
			delete(c.managed, name)
		}
	}
	byHost := map[string]certificateState{}
	for _, state := range states {
		byHost[state.host] = state
	}
	cutoff := now - int64(issuerTick/time.Second)
	kept := c.orderTimes[:0]
	for _, at := range c.orderTimes {
		if at > cutoff {
			kept = append(kept, at)
		}
	}
	c.orderTimes = kept
	for _, name := range hosts {
		if _, ok := c.managed[name]; ok {
			continue
		}
		state, known := byHost[name]
		if known && state.status == "dns_mismatch" && state.nextAttemptAt > now {
			continue
		}
		hasCertificate := known && state.certificatePEM != ""
		if !hasCertificate && len(c.orderTimes) >= maxOrdersPerTick {
			continue
		}
		if _, err := checkDNS(ctx, name, ingress); err != nil {
			slog.Info("skipped an ingress certificate", "host", name, "error", err)
			if err := corrosion.PostTransaction(owner, []corrosion.Statement{failureRow(name, "dns_mismatch", err.Error(), dnsRetryAt(state, known, now), now)}); err != nil {
				return err
			}
			continue
		}
		hostCtx, cancel := context.WithCancel(ctx)
		if err := c.config.ManageAsync(hostCtx, []string{name}); err != nil {
			cancel()
			return err
		}
		if !hasCertificate {
			c.orderTimes = append(c.orderTimes, now)
		}
		c.managed[name] = managedHost{hostCtx, cancel}
	}
	return nil
}

// replace orders new certificates for managed hosts whose resealed rows
// are pending after a key rotation.
func (c *certIssuer) replace(names []string) {
	for _, name := range names {
		managed, ok := c.managed[name]
		c.mu.Lock()
		running := c.replacing[name]
		if ok && !running {
			c.replacing[name] = true
		}
		c.mu.Unlock()
		if !ok || running {
			continue
		}
		go func() {
			if err := c.config.RenewCertAsync(managed.ctx, name, true); err != nil && managed.ctx.Err() == nil {
				slog.Warn("could not replace an ingress certificate", "host", name, "error", err)
			}
			c.mu.Lock()
			delete(c.replacing, name)
			c.mu.Unlock()
		}()
	}
}

// httpsHosts is the sorted set of hosts with a route that is not HTTP-only.
func httpsHosts(routes storedRoutes) []string {
	var hosts []string
	for _, route := range routes.routes {
		if !route.httpOnly {
			hosts = append(hosts, route.host)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// tick brings the issuer in line with the settings and the routes. current
// is the CertMagic setup between ticks.
func tick(ctx context.Context, root string, current **certIssuer) error {
	settings, ok := readIssuer(root)
	if !ok {
		if *current != nil {
			(*current).stop()
			*current = nil
		}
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
	hosts := httpsHosts(routes)
	rows, err := corrosion.Query(owner, statesQuerySQL)
	if err != nil {
		return err
	}
	states := parseStates(rows)
	now := host.UnixSeconds()
	p := plan(hosts, states, now)
	if err := corrosion.PostTransaction(owner, p.housekeeping); err != nil {
		return err
	}
	if *current == nil || (*current).identity != issuerIdentity(root, settings) {
		var orderTimes []int64
		if *current != nil {
			orderTimes = (*current).orderTimes
			(*current).stop()
			*current = nil
		}
		next, err := newCertIssuer(root, settings)
		if err != nil {
			return err
		}
		next.orderTimes = orderTimes
		*current = next
	}
	var ingress []netip.Addr
	for _, text := range settings.PublicIPs {
		if address, ok := parseIP(text); ok {
			ingress = append(ingress, address)
		}
	}
	(*current).storage.update(owner, keys, ingress)
	if err := (*current).manage(ctx, owner, hosts, states, ingress, now); err != nil {
		return err
	}
	(*current).replace(p.replace)
	return nil
}

// issuerSnapshot is the issuer settings and HTTPS host set that the last
// tick was given.
type issuerSnapshot struct {
	issuer   bool
	identity string
	hosts    []string
}

func sameSnapshot(a, b issuerSnapshot) bool {
	return a.issuer == b.issuer && a.identity == b.identity && slices.Equal(a.hosts, b.hosts)
}

// observeIssuer reads the issuer settings and the routed HTTPS hosts
// without writing anything. It reads no Corrosion rows on Nodes that are not
// the issuer or have no TLS key.
func observeIssuer(root string) (issuerSnapshot, error) {
	settings, ok := readIssuer(root)
	if !ok {
		return issuerSnapshot{}, nil
	}
	snapshot := issuerSnapshot{issuer: true, identity: issuerIdentity(root, settings)}
	if len(readKeys(root)) == 0 {
		return snapshot, nil
	}
	identity, err := corrosion.ReadIdentity(root)
	if err != nil || identity == nil {
		return snapshot, err
	}
	routes, err := readStoredRoutes(identity.OwnerNodeIP)
	if err != nil {
		return snapshot, err
	}
	snapshot.hosts = httpsHosts(routes)
	return snapshot, nil
}

// runIssuer runs the issuer every issuerTick until ctx ends. Between those
// ticks it checks every issuerCheckInterval whether the issuer settings or
// the HTTPS hosts changed, and ticks at once when they did. It does nothing
// on Nodes that are not the issuer.
func runIssuer(ctx context.Context, root string) {
	check := time.NewTicker(issuerCheckInterval)
	defer check.Stop()
	var current *certIssuer
	defer func() {
		if current != nil {
			current.stop()
		}
	}()
	var last issuerSnapshot
	var lastTick time.Time
	lastError := ""
	for ctx.Err() == nil {
		snapshot, err := observeIssuer(root)
		changed := err == nil && !sameSnapshot(snapshot, last)
		if changed || time.Since(lastTick) >= issuerTick {
			if changed {
				last = snapshot
			}
			lastTick = time.Now()
			err := tick(ctx, root, &current)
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
		select {
		case <-ctx.Done():
			return
		case <-check.C:
		}
	}
}

// slogCore sends CertMagic's warnings and errors to slog.
type slogCore struct{ fields []zapcore.Field }

func (c slogCore) Enabled(level zapcore.Level) bool { return level >= zapcore.WarnLevel }

func (c slogCore) With(fields []zapcore.Field) zapcore.Core {
	return slogCore{append(slices.Clone(c.fields), fields...)}
}

func (c slogCore) Check(entry zapcore.Entry, checked *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(entry.Level) {
		return checked.AddCore(entry, c)
	}
	return checked
}

func (c slogCore) Write(entry zapcore.Entry, fields []zapcore.Field) error {
	encoder := zapcore.NewMapObjectEncoder()
	for _, field := range append(slices.Clone(c.fields), fields...) {
		field.AddTo(encoder)
	}
	keys := make([]string, 0, len(encoder.Fields))
	for key := range encoder.Fields {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	args := make([]any, 0, 2*len(keys))
	for _, key := range keys {
		args = append(args, key, encoder.Fields[key])
	}
	level := slog.LevelWarn
	if entry.Level >= zapcore.ErrorLevel {
		level = slog.LevelError
	}
	slog.Log(context.Background(), level, "certmagic: "+entry.Message, args...)
	return nil
}

func (slogCore) Sync() error { return nil }
