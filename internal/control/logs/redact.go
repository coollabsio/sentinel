package logs

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const redacted = "[redacted]"

var secretNameParts = [...]string{
	"token", "secret", "password", "passwd", "authorization",
	"credential", "key", "cookie", "env", "private",
}

func isSecretName(name string) bool {
	name = asciiLower(name)
	for _, part := range secretNameParts {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// redactText replaces `name=value` pairs with secret-looking names, bearer
// tokens and JWT-like strings with "[redacted]".
func redactText(input string) string {
	return redactJWTs(redactBearerTokens(redactSecretPairs(input)))
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isNameChar(c byte) bool { return isASCIIAlphanumeric(c) || strings.IndexByte("_-.", c) >= 0 }

func isTokenChar(c byte) bool { return isASCIIAlphanumeric(c) || strings.IndexByte("-._~+/=", c) >= 0 }

func isJWTChar(c byte) bool { return isASCIIAlphanumeric(c) || strings.IndexByte("-_.", c) >= 0 }

func asciiLower(s string) string {
	lower := []byte(s)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + ('a' - 'A')
		}
	}
	return string(lower)
}

func redactSecretPairs(input string) string {
	var output strings.Builder
	rest := input
	for {
		equals := strings.IndexByte(rest, '=')
		if equals < 0 {
			break
		}
		before, after := rest[:equals], rest[equals+1:]
		nameStart := len(before)
		for nameStart > 0 && isNameChar(before[nameStart-1]) {
			nameStart--
		}
		name := before[nameStart:]
		output.WriteString(before)
		output.WriteByte('=')
		if name == "" || !isSecretName(name) {
			rest = after
			continue
		}
		var valueEnd int
		if after != "" && (after[0] == '"' || after[0] == '\'') {
			valueEnd = len(after)
			if index := strings.IndexByte(after[1:], after[0]); index >= 0 {
				valueEnd = index + 2
			}
		} else {
			// Keep `authorization=Bearer <token>` from leaking the token.
			lowercase := asciiLower(after)
			scheme := 0
			for _, prefix := range [...]string{"bearer ", "basic "} {
				if strings.HasPrefix(lowercase, prefix) {
					scheme = len(prefix)
					break
				}
			}
			valueEnd = len(after)
			if index := strings.IndexFunc(after[scheme:], func(r rune) bool {
				return unicode.IsSpace(r) || strings.ContainsRune(",;&", r)
			}); index >= 0 {
				valueEnd = scheme + index
			}
		}
		if valueEnd > 0 {
			output.WriteString(redacted)
		}
		rest = after[valueEnd:]
	}
	output.WriteString(rest)
	return output.String()
}

func redactBearerTokens(input string) string {
	const bearer = "bearer "
	lowercase := asciiLower(input)
	var output strings.Builder
	position := 0
	for {
		found := strings.Index(lowercase[position:], bearer)
		if found < 0 {
			break
		}
		start := position + found
		tokenStart := start + len(bearer)
		boundary := start == 0 || !isASCIIAlphanumeric(input[start-1])
		tokenEnd := len(input)
		for i := tokenStart; i < len(input); i++ {
			if !isTokenChar(input[i]) {
				tokenEnd = i
				break
			}
		}
		output.WriteString(input[position:tokenStart])
		if boundary && tokenEnd > tokenStart {
			output.WriteString(redacted)
			position = tokenEnd
		} else {
			position = tokenStart
		}
	}
	output.WriteString(input[position:])
	return output.String()
}

func redactJWTs(input string) string {
	var output strings.Builder
	position := 0
	for start := 0; start < len(input); start++ {
		if start < position || !isJWTChar(input[start]) {
			continue
		}
		end := len(input)
		for i := start; i < len(input); i++ {
			if !isJWTChar(input[i]) {
				end = i
				break
			}
		}
		candidate := strings.TrimRight(input[start:end], ".")
		if isJWTLike(candidate) {
			output.WriteString(input[position:start])
			output.WriteString(redacted)
			position = start + len(candidate)
		} else {
			output.WriteString(input[position:end])
			position = end
		}
	}
	output.WriteString(input[position:])
	return output.String()
}

func isJWTLike(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	long := true
	for _, part := range parts {
		if part == "" {
			return false
		}
		long = long && len(part) >= 16
	}
	return strings.HasPrefix(parts[0], "eyJ") || long
}

// truncate keeps at most maxBytes bytes of value, cut at a character
// boundary.
func truncate(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}
