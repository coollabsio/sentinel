package corrosion

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
)

// Row is one query result row. Each cell is a JSON value decoded with
// json.Decoder.UseNumber: string, json.Number, bool, nil, []any or
// map[string]any. Numbers stay json.Number so integers stay exact; read them
// with U64 and I64, which follow serde_json's as_u64 and as_i64.
type Row []any

// Str is the cell at index when it is a string.
func (r Row) Str(index int) (string, bool) {
	if index < 0 || index >= len(r) {
		return "", false
	}
	text, ok := r[index].(string)
	return text, ok
}

// U64 is the cell at index when it is an integer in the uint64 range.
func (r Row) U64(index int) (uint64, bool) {
	if index < 0 || index >= len(r) {
		return 0, false
	}
	return AsU64(r[index])
}

// I64 is the cell at index when it is an integer in the int64 range.
func (r Row) I64(index int) (int64, bool) {
	if index < 0 || index >= len(r) {
		return 0, false
	}
	return AsI64(r[index])
}

// AsU64 is serde_json's Value::as_u64 for a value decoded with UseNumber.
func AsU64(value any) (uint64, bool) {
	number, ok := value.(json.Number)
	if !ok || !isInteger(number) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(number), 10, 64)
	return v, err == nil
}

// AsI64 is serde_json's Value::as_i64 for a value decoded with UseNumber.
func AsI64(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok || !isInteger(number) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(number), 10, 64)
	return v, err == nil
}

// isInteger is true for a number that serde_json stores as an integer: no
// fraction, no exponent, and not "-0".
func isInteger(number json.Number) bool {
	return !strings.ContainsAny(string(number), ".eE") && number != "-0"
}

// ParseQueryEvents reads the NDJSON events of a Corrosion query: the rows,
// an error event, or the end of the query. A result without an end is an
// error. The errors are messages for Flux.
func ParseQueryEvents(output []byte) ([]Row, error) {
	rows := []Row{}
	finished := false
	stream := json.NewDecoder(bytes.NewReader(output))
	for {
		var raw json.RawMessage
		if err := stream.Decode(&raw); err == io.EOF {
			break
		} else if err != nil || !utf8.Valid(raw) {
			return nil, errors.New("Corrosion returned invalid query data.")
		}
		var value any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			return nil, errors.New("Corrosion returned invalid query data.")
		}
		event, _ := value.(map[string]any)
		if failure, ok := event["error"]; ok {
			message, ok := failure.(string)
			if !ok {
				message = "unknown error"
			}
			return nil, errors.New("Corrosion could not run the query: " + host.TruncateChars(message, 500))
		}
		if row, ok := event["row"]; ok {
			parts, _ := row.([]any)
			if len(parts) < 2 {
				return nil, errors.New("Corrosion returned an invalid query row.")
			}
			cells, ok := parts[1].([]any)
			if !ok {
				return nil, errors.New("Corrosion returned an invalid query row.")
			}
			rows = append(rows, Row(cells))
		} else if _, ok := event["eoq"]; ok {
			finished = true
		}
	}
	if !finished {
		return nil, errors.New("Corrosion returned an incomplete query result.")
	}
	return rows, nil
}
