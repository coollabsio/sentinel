package ingress

import (
	"fmt"
	"slices"
	"strconv"
)

// obj is a JSON object. It encodes with sorted keys, like a serde_json
// Value without preserve_order.
type obj = map[string]any

// prettyJSON encodes v like serde_json::to_vec_pretty: two-space indent,
// sorted object keys, and only `"`, `\` and control characters escaped.
// Values are obj, []any, string, bool and integers.
func prettyJSON(v any) []byte {
	return appendPretty(nil, v, 0)
}

func appendPretty(out []byte, v any, depth int) []byte {
	newline := func(out []byte, depth int) []byte {
		out = append(out, '\n')
		for range depth {
			out = append(out, "  "...)
		}
		return out
	}
	switch value := v.(type) {
	case obj:
		if len(value) == 0 {
			return append(out, "{}"...)
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		out = append(out, '{')
		for i, key := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			out = newline(out, depth+1)
			out = appendString(out, key)
			out = append(out, ": "...)
			out = appendPretty(out, value[key], depth+1)
		}
		out = newline(out, depth)
		return append(out, '}')
	case []any:
		if len(value) == 0 {
			return append(out, "[]"...)
		}
		out = append(out, '[')
		for i, item := range value {
			if i > 0 {
				out = append(out, ',')
			}
			out = newline(out, depth+1)
			out = appendPretty(out, item, depth+1)
		}
		out = newline(out, depth)
		return append(out, ']')
	case string:
		return appendString(out, value)
	case bool:
		return strconv.AppendBool(out, value)
	case int:
		return strconv.AppendInt(out, int64(value), 10)
	case int64:
		return strconv.AppendInt(out, value, 10)
	case uint32:
		return strconv.AppendUint(out, uint64(value), 10)
	default:
		panic(fmt.Sprintf("ingress: no JSON encoding for %T", v))
	}
}

// appendString encodes s as a JSON string with serde_json's escapes.
func appendString(out []byte, s string) []byte {
	const hex = "0123456789abcdef"
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			out = append(out, `\"`...)
		case c == '\\':
			out = append(out, `\\`...)
		case c == '\b':
			out = append(out, `\b`...)
		case c == '\f':
			out = append(out, `\f`...)
		case c == '\n':
			out = append(out, `\n`...)
		case c == '\r':
			out = append(out, `\r`...)
		case c == '\t':
			out = append(out, `\t`...)
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
		default:
			out = append(out, c)
		}
	}
	return append(out, '"')
}
