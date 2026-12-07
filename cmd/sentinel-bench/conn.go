package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// target is the server under test, parsed once from --base.
type target struct {
	scheme string
	// addr is host:port.
	addr string
	host string
	// prefix is the base URL path, prepended to every request path.
	prefix  string
	token   string
	timeout time.Duration
}

func parseTarget(base, token string, timeoutSecs uint64) (*target, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("invalid --base %q: %w", base, err)
	}
	port := u.Port()
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("invalid --base %q: scheme must be http or https", base)
	case port == "" && u.Scheme == "https":
		port = "443"
	case port == "":
		port = "80"
	}
	return &target{
		scheme:  u.Scheme,
		addr:    net.JoinHostPort(u.Hostname(), port),
		host:    u.Host,
		prefix:  strings.TrimRight(u.Path, "/"),
		token:   token,
		timeout: time.Duration(timeoutSecs) * time.Second,
	}, nil
}

// benchConn is one keep-alive HTTP/1.1 connection, owned by one worker.
//
// It writes requests and reads responses on the caller's goroutine. net/http's
// client hands each request to per-connection reader and writer goroutines,
// which roughly doubles client cost per request (about 40us against 20us for
// /api/health on loopback) and halves c=1 throughput against fast endpoints,
// so the harness rather than the server would set the number.
type benchConn struct {
	t  *target
	c  net.Conn
	br *bufio.Reader
}

func (t *target) conn() *benchConn { return &benchConn{t: t} }

func (b *benchConn) close() {
	if b.c != nil {
		b.c.Close()
		b.c, b.br = nil, nil
	}
}

func (b *benchConn) dial(deadline time.Time) error {
	d := net.Dialer{Deadline: deadline}
	var c net.Conn
	var err error
	if b.t.scheme == "https" {
		c, err = (&tls.Dialer{NetDialer: &d}).Dial("tcp", b.t.addr)
	} else {
		c, err = d.Dial("tcp", b.t.addr)
	}
	if err != nil {
		return err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	b.c, b.br = c, bufio.NewReaderSize(c, 64<<10)
	return nil
}

// get times one authorized GET of path (relative to the base URL), dialing
// when needed and draining the body so the connection is reused. Any error
// drops the connection; the next call redials.
//
// A reused connection the server closed while idle is retried once on a fresh
// one, as hyper does for pooled connections.
func (b *benchConn) get(path string) (int, time.Duration, error) {
	t0 := time.Now()
	deadline := t0.Add(b.t.timeout)
	reused := b.c != nil
	status, err := b.roundTrip(deadline, path)
	if err != nil && reused && !errors.Is(err, os.ErrDeadlineExceeded) {
		b.close()
		status, err = b.roundTrip(deadline, path)
	}
	if err != nil {
		b.close()
		return 0, 0, err
	}
	return status, time.Since(t0), nil
}

func (b *benchConn) roundTrip(deadline time.Time, path string) (int, error) {
	if b.c == nil {
		if err := b.dial(deadline); err != nil {
			return 0, err
		}
	}
	if err := b.c.SetDeadline(deadline); err != nil {
		return 0, err
	}
	req := "GET " + b.t.prefix + path + " HTTP/1.1\r\nHost: " + b.t.host +
		"\r\nAuthorization: Bearer " + b.t.token + "\r\nAccept: */*\r\n\r\n"
	if _, err := io.WriteString(b.c, req); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(b.br, nil)
	if err != nil {
		return 0, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	if resp.Close {
		b.close()
	}
	return resp.StatusCode, nil
}

func (b *benchConn) warmup(path string, n uint) {
	for range n {
		_, _, _ = b.get(path)
	}
}
