package control

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control/trust"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/store"
)

const (
	assignmentPath             = "/api/v1/sentinel/control/assignment"
	assignmentRequestTimeout   = 10 * time.Second
	maxAssignmentResponseBytes = 64 * 1024
	minHeartbeatSeconds        = 10
	maxHeartbeatSeconds        = 120
	defaultRateLimitRetryDelay = 60 * time.Second
	authenticationRetryDelay   = 15 * time.Minute
	unsupportedRetryDelay      = time.Hour
	maxTemporaryRetrySeconds   = 60
	// minStableConnection: a Flux connection that ends sooner without an
	// error (for example a credential that expires at once because the Node
	// clock is ahead) counts as a failed attempt, so reconnects back off.
	minStableConnection = 30 * time.Second
)

// AssignmentErrorKind is the stable class of an assignment failure.
type AssignmentErrorKind int

const (
	InvalidConfiguration AssignmentErrorKind = iota + 1
	InvalidResponse
	Authentication
	Unsupported
	Incompatible
	RateLimited
	Temporary
)

// AssignmentError is a failed assignment request. Its text never contains
// the token or the response body.
type AssignmentError struct {
	Kind AssignmentErrorKind
	// Reason is the detail of InvalidConfiguration and InvalidResponse.
	Reason string
	// RetryAfter is the Retry-After of RateLimited, if Coolify sent one.
	RetryAfter *time.Duration
}

func (e *AssignmentError) Error() string {
	switch e.Kind {
	case InvalidConfiguration:
		return "invalid assignment client configuration: " + e.Reason
	case InvalidResponse:
		return "invalid assignment response: " + e.Reason
	case Authentication:
		return "assignment authentication was rejected"
	case Unsupported:
		return "Coolify does not support Sentinel control assignment"
	case Incompatible:
		return "Sentinel control assignment is incompatible"
	case RateLimited:
		return "assignment request was rate limited"
	}
	return "assignment service is temporarily unavailable"
}

func invalidConfiguration(reason string) *AssignmentError {
	return &AssignmentError{Kind: InvalidConfiguration, Reason: reason}
}

func invalidResponse(reason string) *AssignmentError {
	return &AssignmentError{Kind: InvalidResponse, Reason: reason}
}

var errTemporary = &AssignmentError{Kind: Temporary}

// Assignment is an enabled control assignment from Coolify.
type Assignment struct {
	ServerID            string
	FluxURL             *url.URL
	Credential          string
	CredentialExpiresAt time.Time
	ProtocolMin         uint32
	ProtocolMax         uint32
	HeartbeatInterval   time.Duration
	TrustBundleVersion  uint64
}

// Format prints the assignment with its credential redacted, for every verb.
func (a *Assignment) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "Assignment { server_id: %q, flux_url: %q, credential: \"[REDACTED]\", credential_expires_at: %s, protocol_min: %d, protocol_max: %d, heartbeat_interval: %s, trust_bundle_version: %d }",
		a.ServerID, a.FluxURL, a.CredentialExpiresAt.Format(time.RFC3339), a.ProtocolMin, a.ProtocolMax, a.HeartbeatInterval, a.TrustBundleVersion)
}

// AssignmentOutcome is Enabled when Assignment is set, else Disabled with
// the delay before the next poll.
type AssignmentOutcome struct {
	Assignment *Assignment
	RetryAfter time.Duration
}

// retryDelay is the wait after a failed request. Temporary failures use full
// jitter below a ceiling that doubles per attempt up to 60 s.
func retryDelay(err *AssignmentError, temporaryAttempt uint32, jitterSeed uint64) time.Duration {
	switch err.Kind {
	case Authentication:
		return authenticationRetryDelay
	case Unsupported, Incompatible, InvalidConfiguration, InvalidResponse:
		return unsupportedRetryDelay
	case RateLimited:
		if err.RetryAfter != nil {
			return *err.RetryAfter
		}
		return defaultRateLimitRetryDelay
	}
	ceiling := min(uint64(1)<<min(temporaryAttempt, 6), maxTemporaryRetrySeconds)
	return time.Duration(1+jitterSeed%ceiling) * time.Second
}

func jitterSeed() uint64 { return uint64(time.Now().Nanosecond()) }

// AssignmentClient polls Coolify for the control assignment and holds the
// Flux connection while it is enabled.
type AssignmentClient struct {
	client        *http.Client
	assignmentURL *url.URL
	token         string
	version       string
	controlTLS    config.ControlTLSConfig
	journal       *store.CommandJournal
	// podman is the podman binary of the startup cleanup. Tests replace it.
	podman string
}

// NewAssignmentClient checks the configuration. endpointCA are trusted in
// addition to the system roots.
func NewAssignmentClient(endpoint, token, version string, controlTLS config.ControlTLSConfig, endpointCA []*x509.Certificate) (*AssignmentClient, error) {
	assignmentURL, err := parseAssignmentURL(endpoint)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, invalidConfiguration("token is empty")
	}
	if version == "" {
		return nil, invalidConfiguration("Sentinel version is empty")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	for _, certificate := range endpointCA {
		roots.AddCert(certificate)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig.RootCAs = roots
	journal, err := store.OpenCommandJournalInMemory(7, 100_000)
	if err != nil {
		return nil, invalidConfiguration("command journal could not start")
	}
	return &AssignmentClient{
		client: &http.Client{
			Transport:     transport,
			Timeout:       assignmentRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		assignmentURL: assignmentURL,
		token:         token,
		version:       version,
		controlTLS:    controlTLS,
		journal:       journal,
		podman:        "podman",
	}, nil
}

// WithCommandJournal replaces the in-memory journal with the durable one.
func (c *AssignmentClient) WithCommandJournal(journal *store.CommandJournal) *AssignmentClient {
	c.journal = journal
	return c
}

// Format prints the client with its token redacted, for every verb.
func (c *AssignmentClient) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "AssignmentClient { assignment_url: %q, token: \"[REDACTED]\", sentinel_version: %q, .. }", c.assignmentURL, c.version)
}

type assignmentRequest struct {
	SentinelVersion    string   `json:"sentinel_version"`
	ProtocolMin        uint32   `json:"protocol_min"`
	ProtocolMax        uint32   `json:"protocol_max"`
	Capabilities       []string `json:"capabilities"`
	TrustBundleVersion uint64   `json:"trust_bundle_version"`
}

// Request asks Coolify for the assignment once.
func (c *AssignmentClient) Request(ctx context.Context) (AssignmentOutcome, error) {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(assignmentRequest{
		SentinelVersion:    c.version,
		ProtocolMin:        protocol.ProtocolMin,
		ProtocolMax:        protocol.ProtocolMax,
		Capabilities:       HelloCapabilities(),
		TrustBundleVersion: trust.InstalledVersion(c.controlTLS),
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.assignmentURL.String(), bytes.NewReader(bytes.TrimSuffix(body.Bytes(), []byte("\n"))))
	if err != nil {
		return AssignmentOutcome{}, errTemporary
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.client.Do(request)
	if err != nil {
		return AssignmentOutcome{}, errTemporary
	}
	defer response.Body.Close()

	switch status := response.StatusCode; {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return AssignmentOutcome{}, &AssignmentError{Kind: Authentication}
	case status == http.StatusNotFound:
		return AssignmentOutcome{}, &AssignmentError{Kind: Unsupported}
	case status == http.StatusConflict:
		return AssignmentOutcome{}, &AssignmentError{Kind: Incompatible}
	case status == http.StatusTooManyRequests:
		rateLimited := &AssignmentError{Kind: RateLimited}
		if seconds, ok := parseRustU64(response.Header.Get("Retry-After")); ok {
			delay := time.Duration(seconds) * time.Second
			rateLimited.RetryAfter = &delay
		}
		return AssignmentOutcome{}, rateLimited
	case status >= 500 && status < 600:
		return AssignmentOutcome{}, errTemporary
	case status < 200 || status >= 300:
		return AssignmentOutcome{}, invalidResponse("assignment request was rejected")
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, maxAssignmentResponseBytes+1))
	if len(data) > maxAssignmentResponseBytes {
		return AssignmentOutcome{}, invalidResponse("response exceeds size limit")
	}
	if err != nil {
		return AssignmentOutcome{}, errTemporary
	}
	parsed, err := decodeAssignmentResponse(data)
	if err != nil {
		return AssignmentOutcome{}, invalidResponse("response is not valid JSON")
	}
	return parsed.validate()
}

type assignmentResponse struct {
	Enabled                  bool
	ServerID                 *string
	FluxURL                  *string
	Credential               *string
	CredentialExpiresAt      *string
	ProtocolMin              *uint32
	ProtocolMax              *uint32
	HeartbeatIntervalSeconds *uint64
	TrustBundleVersion       *uint64
	RetryAfterSeconds        *uint64
}

// decodeAssignmentResponse decodes like serde's derive: exact key names, no
// duplicate known keys, `enabled` required, unknown keys ignored.
func decodeAssignmentResponse(data []byte) (*assignmentResponse, error) {
	malformed := errors.New("malformed assignment response")
	if !utf8.Valid(data) {
		return nil, malformed
	}
	var r assignmentResponse
	targets := map[string]any{
		"server_id":                  &r.ServerID,
		"flux_url":                   &r.FluxURL,
		"credential":                 &r.Credential,
		"credential_expires_at":      &r.CredentialExpiresAt,
		"protocol_min":               &r.ProtocolMin,
		"protocol_max":               &r.ProtocolMax,
		"heartbeat_interval_seconds": &r.HeartbeatIntervalSeconds,
		"trust_bundle_version":       &r.TrustBundleVersion,
		"retry_after_seconds":        &r.RetryAfterSeconds,
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, malformed
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, malformed
		}
		key := token.(string)
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, malformed
		}
		target, known := targets[key]
		if key == "enabled" {
			target, known = &r.Enabled, true
			if string(raw) == "null" {
				return nil, malformed
			}
		}
		if !known {
			continue
		}
		if seen[key] {
			return nil, malformed
		}
		seen[key] = true
		if json.Unmarshal(raw, target) != nil {
			return nil, malformed
		}
	}
	if _, err := decoder.Token(); err != nil {
		return nil, malformed
	}
	if _, err := decoder.Token(); err != io.EOF || !seen["enabled"] {
		return nil, malformed
	}
	return &r, nil
}

func (r *assignmentResponse) validate() (AssignmentOutcome, error) {
	if !r.Enabled {
		if r.RetryAfterSeconds == nil || *r.RetryAfterSeconds == 0 {
			return AssignmentOutcome{}, invalidResponse("disabled assignment has no positive retry delay")
		}
		return AssignmentOutcome{RetryAfter: time.Duration(*r.RetryAfterSeconds) * time.Second}, nil
	}
	required := func(value *string, message string) (string, error) {
		if value == nil || *value == "" {
			return "", invalidResponse(message)
		}
		return *value, nil
	}
	serverID, err := required(r.ServerID, "server ID is missing")
	if err != nil {
		return AssignmentOutcome{}, err
	}
	credential, err := required(r.Credential, "credential is missing")
	if err != nil {
		return AssignmentOutcome{}, err
	}
	fluxURLText, err := required(r.FluxURL, "Flux URL is missing")
	if err != nil {
		return AssignmentOutcome{}, err
	}
	fluxURL, ok := parseServiceURL(fluxURLText)
	if !ok {
		return AssignmentOutcome{}, invalidResponse("Flux URL is invalid")
	}
	expiresAtText, err := required(r.CredentialExpiresAt, "credential expiry is missing")
	if err != nil {
		return AssignmentOutcome{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtText)
	if err != nil {
		return AssignmentOutcome{}, invalidResponse("credential expiry is invalid")
	}
	if r.ProtocolMin == nil {
		return AssignmentOutcome{}, invalidResponse("protocol minimum is missing")
	}
	if r.ProtocolMax == nil {
		return AssignmentOutcome{}, invalidResponse("protocol maximum is missing")
	}
	if _, ok := protocol.SelectProtocol(protocol.ProtocolMin, protocol.ProtocolMax, *r.ProtocolMin, *r.ProtocolMax); !ok {
		return AssignmentOutcome{}, invalidResponse("protocol range is incompatible")
	}
	if r.HeartbeatIntervalSeconds == nil {
		return AssignmentOutcome{}, invalidResponse("heartbeat interval is missing")
	}
	if heartbeat := *r.HeartbeatIntervalSeconds; heartbeat < minHeartbeatSeconds || heartbeat > maxHeartbeatSeconds {
		return AssignmentOutcome{}, invalidResponse("heartbeat interval is outside allowed limits")
	}
	if r.TrustBundleVersion == nil || *r.TrustBundleVersion == 0 {
		return AssignmentOutcome{}, invalidResponse("trust bundle version is missing or invalid")
	}
	return AssignmentOutcome{Assignment: &Assignment{
		ServerID:            serverID,
		FluxURL:             fluxURL,
		Credential:          credential,
		CredentialExpiresAt: expiresAt,
		ProtocolMin:         *r.ProtocolMin,
		ProtocolMax:         *r.ProtocolMax,
		HeartbeatInterval:   time.Duration(*r.HeartbeatIntervalSeconds) * time.Second,
		TrustBundleVersion:  *r.TrustBundleVersion,
	}}, nil
}

func parseAssignmentURL(endpoint string) (*url.URL, error) {
	u, ok := parseServiceURL(endpoint)
	if !ok {
		return nil, invalidConfiguration("endpoint is invalid")
	}
	path := strings.TrimRight(u.EscapedPath(), "/") + assignmentPath
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return nil, invalidConfiguration("endpoint is invalid")
	}
	u.Path, u.RawPath = decoded, path
	return u, nil
}

// parseServiceURL accepts an http or https URL with a host and without user
// info, query or fragment, normalized as Rust's url crate prints it.
func parseServiceURL(value string) (*url.URL, bool) {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(value, "#") || u.Opaque != "" {
		return nil, false
	}
	if u.User != nil {
		if password, set := u.User.Password(); u.User.Username() != "" || set && password != "" {
			return nil, false
		}
		u.User = nil
	}
	host := u.Hostname()
	if !strings.Contains(host, ":") {
		var ok bool
		if host, ok = config.DomainToASCII(host); !ok {
			return nil, false
		}
	}
	port := u.Port()
	if port == map[string]string{"http": "80", "https": "443"}[u.Scheme] {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	u.Host = host
	if u.Path == "" {
		u.Path = "/"
	}
	return u, true
}

// parseRustU64 parses like Rust's u64::from_str: an optional "+", then
// decimal digits.
func parseRustU64(value string) (uint64, bool) {
	value = strings.TrimPrefix(value, "+")
	if value == "" || value[0] == '+' || value[0] == '-' {
		return 0, false
	}
	v, err := strconv.ParseUint(value, 10, 64)
	return v, err == nil
}

type pollStatus struct {
	enabled bool
	kind    AssignmentErrorKind
}

// Run polls the assignment and holds the Flux connection until ctx ends.
// build gives the features of every unit; nil runs the core alone.
func (c *AssignmentClient) Run(ctx context.Context, build func(*Node) Features) {
	slog.Info("Sentinel control assignment polling started")
	defer slog.Info("Sentinel control assignment polling stopped")
	controlTLS := c.controlTLS
	node := NewNode("/", c.podman, c.version, &controlTLS)
	var features Features
	if build != nil {
		features = build(node)
	}
	agent := NewAgent(node, c.journal, features)
	servicesCtx, stopServices := context.WithCancel(ctx)
	defer stopServices()
	agent.Start(servicesCtx)

	var last *pollStatus
	var temporaryAttempt, connectionAttempt uint32
	for ctx.Err() == nil {
		outcome, err := c.Request(ctx)
		if ctx.Err() != nil {
			return
		}
		var status pollStatus
		var retryAfter time.Duration
		var requestErr *AssignmentError
		switch {
		case errors.As(err, &requestErr):
			connectionAttempt = 0
			status = pollStatus{kind: requestErr.Kind}
			retryAfter = retryDelay(requestErr, temporaryAttempt, jitterSeed())
			if last == nil || *last != status {
				slog.Warn("Sentinel control assignment request failed", "error", requestErr.Error(), "retry_after_seconds", int64(retryAfter/time.Second))
			}
			if requestErr.Kind == Temporary {
				temporaryAttempt = saturatingIncrement(temporaryAttempt)
			} else {
				temporaryAttempt = 0
			}
		case outcome.Assignment == nil:
			temporaryAttempt, connectionAttempt = 0, 0
			status = pollStatus{}
			retryAfter = outcome.RetryAfter
			if last == nil || *last != status {
				slog.Info("Sentinel control assignment is disabled", "retry_after_seconds", int64(retryAfter/time.Second))
			}
		default:
			temporaryAttempt = 0
			status = pollStatus{enabled: true}
			connectedAt := time.Now()
			err := agent.Connect(ctx, outcome.Assignment)
			switch {
			case err == nil && time.Since(connectedAt) >= minStableConnection:
				connectionAttempt = 0
				retryAfter = time.Second
			case err == nil:
				retryAfter = retryDelay(errTemporary, connectionAttempt, jitterSeed())
				if ctx.Err() == nil {
					slog.Warn("Sentinel Flux connection ended soon after it started; check the Node clock if this repeats", "retry_after_seconds", int64(retryAfter/time.Second))
				}
				connectionAttempt = saturatingIncrement(connectionAttempt)
			default:
				retryAfter = retryDelay(errTemporary, connectionAttempt, jitterSeed())
				slog.Warn("Sentinel Flux connection failed", "error", err.Error(), "retry_after_seconds", int64(retryAfter/time.Second))
				connectionAttempt = saturatingIncrement(connectionAttempt)
			}
		}
		last = &status

		timer := time.NewTimer(retryAfter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func saturatingIncrement(v uint32) uint32 {
	if v == ^uint32(0) {
		return v
	}
	return v + 1
}
