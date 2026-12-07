package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	// maxDownloadBytes refuses bodies larger than this. The largest
	// legitimate candidate, a GeoLite2-City tarball, is well under 100 MiB.
	maxDownloadBytes = 512 << 20
	// readTimeout bounds each read, not the whole download: a city database
	// is 26-60 MB, which takes minutes on a slow link.
	readTimeout = 60 * time.Second
	// totalTimeout is the safety net for a server that trickles bytes just
	// inside readTimeout.
	totalTimeout   = time.Hour
	connectTimeout = 15 * time.Second
)

// newClient is the download client: a 15 s connect timeout, readTimeout per
// read (response head included), and totalTimeout for the whole request.
func newClient(readTimeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: connectTimeout}
	return &http.Client{
		Timeout: totalTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &readTimeoutConn{Conn: conn, timeout: readTimeout}, nil
			},
			TLSHandshakeTimeout: connectTimeout,
			ForceAttemptHTTP2:   true,
			// The body is an archive; never decode Content-Encoding.
			DisableCompression: true,
		},
	}
}

type readTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (c *readTimeoutConn) Read(b []byte) (int, error) {
	if err := c.Conn.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

type fetched struct {
	notModified  bool
	body         string
	etag         *string
	lastModified *string
}

// fetch is a conditional GET of source with the body spooled to a file in
// dbDir. etag and lastModified are the validators of the loaded copy of this
// exact URL, if any. A failed or cancelled fetch leaves no body file.
func fetch(ctx context.Context, client *http.Client, source Source, dbDir string, etag, lastModified *string) (fetched, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return fetched{}, downloadError(source, describe(err))
	}
	req.Header.Set("Accept", "*/*")
	// An empty value suppresses Go's default User-Agent; the Rust client sent none.
	req.Header.Set("User-Agent", "")
	// Prefer ETag: servers that receive both validators ignore the date.
	if etag != nil {
		req.Header.Set("If-None-Match", *etag)
	} else if lastModified != nil {
		req.Header.Set("If-Modified-Since", *lastModified)
	}

	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fetched{}, ctxErr
		}
		return fetched{}, downloadError(source, describe(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		// With no conditional headers sent, 304 is a protocol violation.
		if etag == nil && lastModified == nil {
			return fetched{}, downloadError(source, "unexpected 304 without conditional request")
		}
		return fetched{notModified: true}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fetched{}, downloadError(source, "http "+statusText(resp.StatusCode))
	}
	if resp.ContentLength > maxDownloadBytes {
		return fetched{}, downloadError(source, fmt.Sprintf("content-length %d exceeds %d", resp.ContentLength, maxDownloadBytes))
	}

	body := filepath.Join(dbDir, downloadFile)
	if err := spool(ctx, resp.Body, source, body); err != nil {
		_ = syscall.Unlink(body)
		return fetched{}, err
	}
	return fetched{
		body:         body,
		etag:         headerValue(resp.Header, "ETag"),
		lastModified: headerValue(resp.Header, "Last-Modified"),
	}, nil
}

// spool writes the response body to path chunk by chunk, so a city database
// is never held in memory.
func spool(ctx context.Context, body io.Reader, source Source, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return ioError(err)
	}
	defer file.Close()
	buf := make([]byte, 64<<10)
	var total int64
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxDownloadBytes {
				return downloadError(source, fmt.Sprintf("body exceeds %d bytes", maxDownloadBytes))
			}
			if _, err := file.Write(buf[:n]); err != nil {
				return ioError(err)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return downloadError(source, "body: "+describe(readErr))
		}
	}
	if err := file.Close(); err != nil {
		return ioError(err)
	}
	return nil
}

func downloadError(source Source, detail string) error {
	return &Error{Kind: KindDownload, Msg: source.RedactedURL() + ": " + detail}
}

// describe is err without its URL, which may hold the license key, saying
// so plainly when it was a timeout.
func describe(err error) string {
	cause := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		cause = urlErr.Err
	}
	msg := RedactURL(cause.Error())
	if isTimeout(err) {
		return "timed out: " + msg
	}
	return msg
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// statusText matches the Rust StatusCode display: code and canonical reason.
func statusText(code int) string {
	reason := http.StatusText(code)
	if reason == "" {
		reason = "<unknown status code>"
	}
	return fmt.Sprintf("%d %s", code, reason)
}

// headerValue is the first value of name, nil when absent or not visible
// ASCII (as the Rust HeaderValue::to_str).
func headerValue(h http.Header, name string) *string {
	values := h.Values(name)
	if len(values) == 0 {
		return nil
	}
	v := values[0]
	for i := 0; i < len(v); i++ {
		if b := v[i]; (b < 0x20 || b == 0x7f) && b != '\t' || b > 0x7f {
			return nil
		}
	}
	return &v
}
