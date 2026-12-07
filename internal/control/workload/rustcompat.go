package workload

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"unicode"
)

// jsonString encodes s the way serde_json does: only `"`, `\` and control
// characters are escaped, so `<`, `>`, `&`, U+2028 and U+2029 stay as they
// are, unlike encoding/json.
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// jsonStrings encodes a list of strings like serde_json::to_string.
func jsonStrings(values []string) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = jsonString(value)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// hasLoneSurrogate reports whether a JSON text has a \u escape of a UTF-16
// surrogate without its pair. serde_json refuses it; encoding/json replaces
// it with U+FFFD.
func hasLoneSurrogate(text string) bool {
	escape := func(i int) (rune, bool) {
		if i+6 > len(text) || text[i] != '\\' || text[i+1] != 'u' {
			return 0, false
		}
		var r rune
		for _, c := range text[i+2 : i+6] {
			switch {
			case c >= '0' && c <= '9':
				r = r<<4 | (c - '0')
			case c >= 'a' && c <= 'f':
				r = r<<4 | (c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				r = r<<4 | (c - 'A' + 10)
			default:
				return 0, false
			}
		}
		return r, true
	}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		r, ok := escape(i)
		if !ok {
			i++
			continue
		}
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			low, ok := escape(i + 6)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case r >= 0xDC00 && r <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}

// parseIP parses an address like Rust's IpAddr::from_str: no zone.
func parseIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

// parseU32 parses a decimal like Rust's u32::from_str: an optional "+",
// then digits.
func parseU32(s string) (uint32, bool) {
	value, ok := parseU64(s)
	if !ok || value > 1<<32-1 {
		return 0, false
	}
	return uint32(value), true
}

// parseU64 parses a decimal like Rust's u64::from_str.
func parseU64(s string) (uint64, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return 0, false
	}
	var value uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		next := value*10 + uint64(c-'0')
		if next/10 != value {
			return 0, false
		}
		value = next
	}
	return value, true
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func isASCIIAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// rustLines splits like Rust's str::lines: at "\n", with a "\r" before it
// removed, and without an empty last line.
func rustLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		if trimmed, ok := strings.CutSuffix(line, "\n"); ok {
			lines[i] = strings.TrimSuffix(trimmed, "\r")
		}
	}
	return lines
}

// rustDebug formats s like Rust's `{:?}` of a str.
func rustDebug(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		case '\n':
			b.WriteString(`\n`)
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case 0:
			b.WriteString(`\0`)
		default:
			if unicode.IsPrint(r) || r == ' ' {
				b.WriteRune(r)
			} else {
				fmt.Fprintf(&b, `\u{%x}`, r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ioErrorKind is the text of the Rust io::ErrorKind that the standard
// library gives this error on Linux.
func ioErrorKind(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "uncategorized error"
	}
	switch errno {
	case syscall.ENOENT:
		return "entity not found"
	case syscall.EACCES, syscall.EPERM:
		return "permission denied"
	case syscall.ENOTDIR:
		return "not a directory"
	case syscall.EISDIR:
		return "is a directory"
	case syscall.ELOOP:
		return "filesystem loop or indirection limit (e.g. symlink loop)"
	case syscall.ENAMETOOLONG:
		return "invalid filename"
	case syscall.EINVAL:
		return "invalid input parameter"
	case syscall.ENOMEM:
		return "out of memory"
	case syscall.EINTR:
		return "operation interrupted"
	case syscall.EBUSY:
		return "resource busy"
	case syscall.ESTALE:
		return "stale network file handle"
	case syscall.ETIMEDOUT:
		return "timed out"
	case syscall.EAGAIN:
		return "operation would block"
	}
	return "uncategorized error"
}
