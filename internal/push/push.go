// Package push sends the push payload (containers, disk, host summary and
// usage) to Coolify on an interval, and records the outcome for
// /api/push-status.
package push

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/serdejson"
)

// MaxErrorChars bounds Status.LastError (in chars), so a large response body
// echoed in a StatusError can't bloat /api/push-status.
const MaxErrorChars = 500

// maxRetryAfter bounds a Retry-After wait, so a wrong header cannot stop
// pushes for days.
const maxRetryAfter = 24 * time.Hour

// maxBodyChars bounds the response body kept in a StatusError.
const maxBodyChars = 4096

type DockerError struct{ Err error }

func (e *DockerError) Error() string { return "docker: " + e.Err.Error() }
func (e *DockerError) Unwrap() error { return e.Err }

// HTTPError is a request that got no response. Its text omits the cause, like
// reqwest's; ErrorMessage appends it.
type HTTPError struct {
	URL string
	Err error
}

func (e *HTTPError) Error() string {
	return "http: error sending request for url (" + e.URL + ")"
}
func (e *HTTPError) Unwrap() error { return e.Err }

// httpError drops the *url.Error layer of a client error: its text repeats
// the URL that HTTPError already names.
func httpError(rawURL string, err error) *HTTPError {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return &HTTPError{URL: rawURL, Err: err}
}

type IOError struct{ Err error }

func (e *IOError) Error() string { return "io: " + e.Err.Error() }
func (e *IOError) Unwrap() error { return e.Err }

type EndpointCAError struct {
	Path   string
	Reason string
}

func (e *EndpointCAError) Error() string {
	return "PUSH_ENDPOINT_CA_PATH " + e.Path + ": " + e.Reason
}

// StatusError is a non-2xx response.
type StatusError struct {
	URL    string
	Status uint16
	Body   string
	// RetryAfter is the wait Coolify asked for with Retry-After, capped at 24
	// hours, nil when the header is absent or not a number of seconds.
	RetryAfter *time.Duration
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("push to %s returned %d: %s", e.URL, e.Status, e.Body)
}

// ErrorMessage is the error's text followed by its cause chain, skipping a
// cause whose text is already included. The cause tells DNS, TLS and
// connection refused apart.
func ErrorMessage(err error) string {
	message := err.Error()
	for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(cause) {
		if text := cause.Error(); !strings.Contains(message, text) {
			message += ": " + text
		}
	}
	return message
}

// Status is the outcome of the most recent push attempts, served by
// /api/push-status. It stays zero when push is disabled.
type Status struct {
	LastAttemptAt *time.Time
	LastSuccessAt *time.Time
	// LastError is the error chain of the last failed attempt, at most
	// MaxErrorChars chars. A success clears it.
	LastError *string
	// LastStatus is the HTTP status of the last failed attempt when it was a
	// non-2xx response. A success clears it.
	LastStatus          *uint16
	ConsecutiveFailures uint64
}

func (s *Status) RecordSuccess(at time.Time) {
	s.LastAttemptAt = &at
	s.LastSuccessAt = &at
	s.LastError = nil
	s.LastStatus = nil
	s.ConsecutiveFailures = 0
}

func (s *Status) RecordFailure(at time.Time, err error) {
	s.LastAttemptAt = &at
	message := truncateChars(ErrorMessage(err), MaxErrorChars)
	s.LastError = &message
	s.LastStatus = nil
	var statusErr *StatusError
	if errors.As(err, &statusErr) {
		code := statusErr.Status
		s.LastStatus = &code
	}
	if s.ConsecutiveFailures != math.MaxUint64 {
		s.ConsecutiveFailures++
	}
}

// SharedStatus is written by the push loop and read by the API.
type SharedStatus struct {
	mu     sync.Mutex
	status Status
}

func (s *SharedStatus) Snapshot() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// RecordAttempt applies one push attempt's outcome (err nil on success).
func RecordAttempt(status *SharedStatus, at time.Time, err error) {
	status.mu.Lock()
	defer status.mu.Unlock()
	if err == nil {
		status.status.RecordSuccess(at)
	} else {
		status.status.RecordFailure(at, err)
	}
}

func truncateChars(text string, limit int) string {
	count := 0
	for index := range text {
		if count == limit {
			return text[:index]
		}
		count++
	}
	return text
}

// LoadEndpointCA reads the PEM CA certificates at PUSH_ENDPOINT_CA_PATH. The
// HTTP clients add them to the system roots (RootCAs), so a public
// certificate still verifies.
func LoadEndpointCA(path string) ([]*x509.Certificate, error) {
	invalid := func(reason string) error { return &EndpointCAError{Path: path, Reason: reason} }
	data, err := os.ReadFile(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, invalid(pathErr.Err.Error())
		}
		return nil, invalid(err.Error())
	}
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, invalid(err.Error())
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, invalid("the file has no PEM certificate")
	}
	return certificates, nil
}

// RootCAs is the system roots plus extra, or nil (the system roots) when
// extra is empty.
func RootCAs(extra []*x509.Certificate) *x509.CertPool {
	if len(extra) == 0 {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	for _, certificate := range extra {
		pool.AddCert(certificate)
	}
	return pool
}

// NewRequest builds the push POST. Coolify reads X-Sentinel-Version on every
// push to detect an outdated Sentinel without an SSH round trip.
func NewRequest(ctx context.Context, url string, cfg *config.Config, payload []byte) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-Sentinel-Version", cfg.Version)
	request.Header.Set("Authorization", "Bearer "+cfg.Token)
	// reqwest sends no User-Agent; an empty value stops net/http's default.
	request.Header.Set("User-Agent", "")
	return request, nil
}

type Pusher struct {
	config  *config.Config
	url     string
	payload *PayloadBuilder
	client  *http.Client
	status  *SharedStatus
}

func NewPusher(cfg *config.Config, url string, payload *PayloadBuilder, status *SharedStatus, endpointCA []*x509.Certificate) *Pusher {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{RootCAs: RootCAs(endpointCA)},
		Protocols:           protocols,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Pusher{
		config:  cfg,
		url:     url,
		payload: payload,
		client:  &http.Client{Transport: transport, Timeout: 10 * time.Second},
		status:  status,
	}
}

// Run pushes every PushIntervalSeconds, the first push one full period after
// start, until ctx is done. An attempt in flight finishes before Run returns.
func (p *Pusher) Run(ctx context.Context) {
	period := time.Duration(p.config.PushIntervalSeconds) * time.Second
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Info("stopping push service")
			return
		case <-ticker.C:
		}
		err := p.PushOnce(context.WithoutCancel(ctx))
		if err != nil {
			slog.Warn("push operation failed", "error", err.Error())
		}
		RecordAttempt(p.status, time.Now().UTC(), err)

		// Coolify sends Retry-After when it rejects pushes from this server
		// for a long time (deleted server, unpaid subscription). Wait, then
		// push again.
		var statusErr *StatusError
		if !errors.As(err, &statusErr) || statusErr.RetryAfter == nil {
			continue
		}
		wait := *statusErr.RetryAfter
		slog.Warn("Coolify asked to pause pushes", "retry_after_seconds", uint64(wait/time.Second))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			slog.Info("stopping push service")
			return
		case <-timer.C:
			ticker.Reset(period)
		}
	}
}

func (p *Pusher) PushOnce(ctx context.Context) error {
	slog.Info("pushing", "url", p.url)
	payload, err := p.payload.Build(ctx)
	if err != nil {
		return err
	}
	request, err := NewRequest(ctx, p.url, p.config, payload)
	if err != nil {
		return &HTTPError{URL: p.url, Err: err}
	}
	response, err := p.client.Do(request)
	if err != nil {
		return httpError(p.url, err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	retryAfter := parseRetryAfter(response.Header.Get("Retry-After"))
	body, err := io.ReadAll(response.Body)
	if err != nil {
		body = nil
	}
	return &StatusError{
		URL:        p.url,
		Status:     uint16(response.StatusCode),
		Body:       strings.TrimSpace(truncateChars(serdejson.LossyString(body), maxBodyChars)),
		RetryAfter: retryAfter,
	}
}

// parseRetryAfter reads a delay in seconds as Rust's u64 parse does (an
// optional leading '+'). HTTP dates and header values with non-visible-ASCII
// bytes give nil.
func parseRetryAfter(value string) *time.Duration {
	for index := 0; index < len(value); index++ {
		if c := value[index]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return nil
		}
	}
	value = strings.TrimSpace(value)
	digits := strings.TrimPrefix(value, "+")
	if digits == "" || digits[0] == '+' || digits[0] == '-' {
		return nil
	}
	seconds, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return nil
	}
	wait := maxRetryAfter
	if seconds < uint64(maxRetryAfter/time.Second) {
		wait = time.Duration(seconds) * time.Second
	}
	return &wait
}
