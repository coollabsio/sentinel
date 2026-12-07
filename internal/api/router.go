package api

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

// The router reproduces what axum 0.8 (matchit) let a client see: routes
// match the raw, still percent-encoded path; a parameter matches one
// segment, empty included; nothing is normalized or redirected; GET routes
// answer HEAD; another method gets 405 with `Allow: GET,HEAD` and an empty
// body. The bearer check wraps every route and the fallback.

type response struct {
	status      int
	contentType string
	body        []byte
}

type request struct {
	http   *http.Request
	params []string
	names  []string
}

// pathParams returns the path parameters, percent-decoded. A value that is
// not UTF-8 after decoding is rejected like axum's Path extractor.
func (r *request) pathParams() ([]string, *response) {
	out := make([]string, len(r.params))
	for i, raw := range r.params {
		v := percentDecode(raw)
		if !utf8.Valid(v) {
			resp := plainText(http.StatusBadRequest, "Invalid URL: Invalid UTF-8 in `"+r.names[i]+"`")
			return nil, &resp
		}
		out[i] = string(v)
	}
	return out, nil
}

type route struct {
	pattern string
	handle  func(*request) response
}

const paramSegment = "{}"

type compiledRoute struct {
	segments []string // paramSegment or a literal segment
	names    []string
	handle   func(*request) response
}

func compile(routes []route) []compiledRoute {
	out := make([]compiledRoute, len(routes))
	for i, rt := range routes {
		c := compiledRoute{handle: rt.handle}
		for _, seg := range strings.Split(rt.pattern, "/") {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				c.segments = append(c.segments, paramSegment)
				c.names = append(c.names, seg[1:len(seg)-1])
				continue
			}
			c.segments = append(c.segments, seg)
		}
		out[i] = c
	}
	return out
}

func (c *compiledRoute) match(path []string) ([]string, bool) {
	if len(path) != len(c.segments) {
		return nil, false
	}
	var params []string
	for i, seg := range c.segments {
		switch {
		case seg == paramSegment:
			params = append(params, path[i])
		case seg != path[i]:
			return nil, false
		}
	}
	return params, true
}

type router struct {
	routes   []compiledRoute
	fallback response
	// authHeader is the expected Authorization value; empty disables the check.
	authHeader string
}

var publicPaths = [...]string{"/api/health", "/api/version"}

func (rt *router) authorized(r *http.Request, path string) bool {
	if rt.authHeader == "" {
		return true
	}
	for _, p := range publicPaths {
		if path == p {
			return true
		}
	}
	provided := ""
	if values := r.Header.Values("Authorization"); len(values) > 0 && visibleASCII(values[0]) {
		provided = values[0]
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(rt.authHeader)) == 1
}

func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := rawPath(r)
	segments := strings.Split(path, "/")
	var matched *compiledRoute
	var params []string
	for i := range rt.routes {
		if p, ok := rt.routes[i].match(segments); ok {
			matched, params = &rt.routes[i], p
			break
		}
	}
	methodAllowed := r.Method == http.MethodGet || r.Method == http.MethodHead
	var resp response
	switch {
	case !rt.authorized(r, path):
		resp = jsonResponse(http.StatusUnauthorized, errorBody{Error: "Unauthorized"})
	case matched == nil:
		resp = rt.fallback
	case !methodAllowed:
		resp = response{status: http.StatusMethodNotAllowed}
	default:
		resp = matched.handle(&request{http: r, params: params, names: matched.names})
	}
	if matched != nil && !methodAllowed {
		w.Header().Set("Allow", "GET,HEAD")
	}
	write(w, resp, r.Method != http.MethodHead)
}

// rawPath is the request path as the client sent it, still percent-encoded,
// which is what axum matched against.
func rawPath(r *http.Request) string {
	uri := r.RequestURI
	if !strings.HasPrefix(uri, "/") {
		return r.URL.EscapedPath()
	}
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		uri = uri[:i]
	}
	return uri
}

// write sends resp. A HEAD answer keeps the Content-Length of the body it
// leaves out, as axum did.
func write(w http.ResponseWriter, resp response, withBody bool) {
	h := w.Header()
	if resp.contentType != "" {
		h.Set("Content-Type", resp.contentType)
	}
	h.Set("Content-Length", strconv.Itoa(len(resp.body)))
	w.WriteHeader(resp.status)
	if withBody && len(resp.body) > 0 {
		_, _ = w.Write(resp.body)
	}
}

type errorBody struct {
	Error string `json:"error"`
}

func jsonResponse(status int, v any) response {
	body, err := serdejson.Marshal(v)
	if err != nil {
		return internalError(err)
	}
	return response{status: status, contentType: "application/json", body: body}
}

func ok(v any) response { return jsonResponse(http.StatusOK, v) }

func text(s string) response {
	return plainText(http.StatusOK, s)
}

func plainText(status int, s string) response {
	return response{status: status, contentType: "text/plain; charset=utf-8", body: []byte(s)}
}

func badRequest(message string) response {
	return jsonResponse(http.StatusBadRequest, errorBody{Error: message})
}

// internalError logs the cause and answers a fixed body, so no internal
// detail reaches the client.
func internalError(err error) response {
	slog.Error("API request failed", "error", err.Error())
	body := []byte(`{"error":"Internal server error"}`)
	return response{status: http.StatusInternalServerError, contentType: "application/json", body: body}
}

// visibleASCII is http::HeaderValue::to_str's test; a value that fails it
// reads as no header.
func visibleASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}
