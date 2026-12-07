package corrosion

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
)

// Statement is one SQL statement of a Corrosion transaction. It is sent as
// the JSON array `[sql, params]`. Params holds strings, integers and bools.
type Statement struct {
	SQL    string
	Params []any
}

// API POSTs body to this Node's Corrosion HTTP API at `/v1/<path>` and
// returns the response body. The errors are messages for Flux.
func API(ownerNodeIP, path string, body []byte) ([]byte, error) {
	owner, ok := host.ParseIPv4(ownerNodeIP)
	if !ok {
		return nil, errors.New("The Node owner address is invalid.")
	}
	// The body is streamed over stdin: a single argv entry is capped at 128 KiB.
	cmd := exec.Command("curl",
		"--fail-with-body",
		"--silent",
		"--show-error",
		"--connect-timeout",
		"5",
		"--max-time",
		"20",
		"--header",
		"Content-Type: application/json",
		"--data-binary",
		"@-",
		fmt.Sprintf("http://%s:8080/v1/%s", owner, path),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, errors.New("curl input is unavailable.")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("curl is unavailable.")
	}
	_, written := stdin.Write(body)
	stdin.Close()
	err = cmd.Wait()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, errors.New("Corrosion could not be reached.")
	}
	if written != nil {
		return nil, errors.New("The Corrosion request could not be sent.")
	}
	if cmd.ProcessState.Success() {
		return stdout.Bytes(), nil
	}
	var parts []string
	for _, part := range [][]byte{stdout.Bytes(), stderr.Bytes()} {
		if text := host.TrimmedLossy(part); text != "" {
			parts = append(parts, text)
		}
	}
	if message := host.TruncateChars(strings.Join(parts, " "), 500); message != "" {
		return nil, errors.New(message)
	}
	return nil, errors.New("Corrosion rejected the request.")
}

// PostTransaction applies the statements in one Corrosion transaction.
func PostTransaction(ownerNodeIP string, transaction []Statement) error {
	var body []byte
	body = append(body, '[')
	for i, statement := range transaction {
		if i > 0 {
			body = append(body, ',')
		}
		var err error
		if body, err = appendStatement(body, statement); err != nil {
			return errors.New("The Corrosion transaction could not be encoded.")
		}
	}
	body = append(body, ']')
	_, err := API(ownerNodeIP, "transactions", body)
	return err
}

// Query runs a read query and returns its rows. Without params the query is
// sent as a JSON string, with params as the array `[sql, params]`.
func Query(ownerNodeIP, sql string, params ...any) ([]Row, error) {
	var body []byte
	if len(params) == 0 {
		body = appendString(nil, sql)
	} else {
		var err error
		if body, err = appendStatement(nil, Statement{SQL: sql, Params: params}); err != nil {
			return nil, errors.New("The Corrosion query could not be encoded.")
		}
	}
	output, err := API(ownerNodeIP, "queries", body)
	if err != nil {
		return nil, err
	}
	return ParseQueryEvents(output)
}

// appendStatement encodes a statement the way serde_json encodes
// `json!([sql, [params...]])`.
func appendStatement(out []byte, statement Statement) ([]byte, error) {
	out = append(out, '[')
	out = appendString(out, statement.SQL)
	out = append(out, ",["...)
	for i, param := range statement.Params {
		if i > 0 {
			out = append(out, ',')
		}
		switch value := param.(type) {
		case string:
			out = appendString(out, value)
		default:
			var encoded bytes.Buffer
			encoder := json.NewEncoder(&encoded)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(value); err != nil {
				return nil, err
			}
			out = append(out, bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))...)
		}
	}
	return append(out, "]]"...), nil
}

// appendString encodes s as a JSON string with serde_json's escapes: only
// `"`, `\` and control characters below U+0020 are escaped.
func appendString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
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
			const hex = "0123456789abcdef"
			out = append(out, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
		default:
			out = append(out, c)
		}
	}
	return append(out, '"')
}
