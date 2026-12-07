package api

import (
	"net/http"
	"strings"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

// query is a query string decoded the way axum's Query extractor decoded it
// into a struct of Option<String> fields (serde_urlencoded): pairs split on
// '&', '+' is a space, bad percent escapes stay literal, invalid UTF-8 turns
// into U+FFFD, unknown keys are ignored, and a known key given twice is an
// error. A missing key reads as "", and every handler treats `?from=` like
// no `from`.
type query map[string]string

func parseQuery(r *http.Request, fields ...string) (query, *response) {
	out := query{}
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		name := formDecode(key)
		for _, f := range fields {
			if f != name {
				continue
			}
			if _, dup := out[name]; dup {
				resp := plainText(http.StatusBadRequest, "Failed to deserialize query string: duplicate field `"+name+"`")
				return nil, &resp
			}
			out[name] = formDecode(value)
		}
	}
	return out, nil
}

func formDecode(s string) string {
	return serdejson.LossyString(percentDecode(strings.ReplaceAll(s, "+", " ")))
}

// percentDecode decodes %XX escapes and keeps any other '%' as it is, like
// the percent-encoding crate.
func percentDecode(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return out
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
