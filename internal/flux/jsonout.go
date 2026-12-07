package flux

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The responses keep the bytes of serde_json: no HTML escaping, U+2028 and
// U+2029 unescaped, a whole f64 as `3.0`, and the keys of an untyped object
// sorted (a Go map is encoded sorted, like a serde_json::Map).

func marshalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return unescapeLineSeparators(bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))), nil
}

// unescapeLineSeparators undoes the `\u2028` and `\u2029` escapes of
// encoding/json. Every backslash in JSON output starts an escape, so a pair
// is skipped whole.
func unescapeLineSeparators(data []byte) []byte {
	if !bytes.Contains(data, []byte(`\u202`)) {
		return data
	}
	result := make([]byte, 0, len(data))
	for index := 0; index < len(data); index++ {
		if data[index] != '\\' || index+1 == len(data) {
			result = append(result, data[index])
			continue
		}
		if escape := string(data[index:min(index+6, len(data))]); escape == `\u2028` || escape == `\u2029` {
			result = utf8.AppendRune(result, rune(0x2028+int(escape[5]-'8')))
			index += 5
			continue
		}
		result = append(result, data[index], data[index+1])
		index++
	}
	return result
}

func writeJSON(writer http.ResponseWriter, value any) {
	body, err := marshalJSON(value)
	if err != nil {
		writeText(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func writeText(writer http.ResponseWriter, status int, message string) {
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(message))
}

// float64JSON is an f64 that serde_json writes: the shortest round-trip
// digits, `.0` on a whole number, an exponent outside 1e-5..1e16, and null
// for NaN and infinities.
type float64JSON float64

func (value float64JSON) MarshalJSON() ([]byte, error) {
	return []byte(formatFloat(float64(value))), nil
}

func optionalFloat(value *float64) *float64JSON {
	if value == nil {
		return nil
	}
	converted := float64JSON(*value)
	return &converted
}

// formatFloat lays out the shortest digits as serde_json 1.0.151 does.
func formatFloat(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "null"
	}
	if value == 0 {
		if math.Signbit(value) {
			return "-0.0"
		}
		return "0.0"
	}
	sign := ""
	if value < 0 {
		sign = "-"
		value = -value
	}
	mantissa, exponentText, _ := strings.Cut(strconv.FormatFloat(value, 'e', -1, 64), "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	exponent, _ := strconv.Atoi(exponentText)
	length := len(digits)
	// The value is 0.digits * 10^point.
	point := exponent + 1
	k := point - length
	var text string
	switch {
	case k >= 0 && point <= 16:
		text = digits + strings.Repeat("0", k) + ".0"
	case point > 0 && point <= 16:
		text = digits[:point] + "." + digits[point:]
	case point > -5 && point <= 0:
		text = "0." + strings.Repeat("0", -point) + digits
	case length == 1:
		text = digits + exponentSuffix(point-1)
	default:
		text = digits[:1] + "." + digits[1:] + exponentSuffix(point-1)
	}
	return sign + text
}

// exponentSuffix writes a positive exponent with its sign, as serde_json does.
func exponentSuffix(exponent int) string {
	if exponent < 0 {
		return "e" + strconv.Itoa(exponent)
	}
	return "e+" + strconv.Itoa(exponent)
}

// lossyString is String::from_utf8_lossy: each maximal invalid subsequence
// becomes one U+FFFD.
func lossyString(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var builder strings.Builder
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r != utf8.RuneError || size > 1 {
			builder.Write(data[:size])
			data = data[size:]
			continue
		}
		builder.WriteRune(utf8.RuneError)
		data = data[invalidPrefixLength(data):]
	}
	return builder.String()
}

// invalidPrefixLength is the length of the maximal subpart of an ill-formed
// sequence at the start of data (Unicode 3.9, table 3-7), at least 1.
func invalidPrefixLength(data []byte) int {
	first := data[0]
	var need int
	lower, upper := byte(0x80), byte(0xBF)
	switch {
	case first >= 0xC2 && first <= 0xDF:
		need = 1
	case first == 0xE0:
		need, lower = 2, 0xA0
	case first >= 0xE1 && first <= 0xEC, first == 0xEE, first == 0xEF:
		need = 2
	case first == 0xED:
		need, upper = 2, 0x9F
	case first == 0xF0:
		need, lower = 3, 0x90
	case first >= 0xF1 && first <= 0xF3:
		need = 3
	case first == 0xF4:
		need, upper = 3, 0x8F
	default:
		return 1
	}
	length := 1
	for ; length <= need && length < len(data); length++ {
		if data[length] < lower || data[length] > upper {
			break
		}
		lower, upper = 0x80, 0xBF
	}
	return length
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func nonNilMap(values map[string]string) map[string]string {
	if values == nil {
		return map[string]string{}
	}
	return values
}
