package main

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

// TestCommandLineMatchesTheRustBinary replays testdata/cli.json, the
// output, error text and exit code of the Rust binary for each command
// line (testdata/gen-cli-golden.py).
func TestCommandLineMatchesTheRustBinary(t *testing.T) {
	data, err := os.ReadFile("testdata/cli.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Args           []string
		Code           int
		Stdout, Stderr string
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(strings.Join(c.Args, " "), func(t *testing.T) {
			stdout, stderr, code := output(t, sentinelCommand(t.TempDir(), c.Args))
			if code != c.Code || stdout != c.Stdout || stderr != c.Stderr {
				t.Errorf("args %q\ngot  %d stdout %q stderr %q\nwant %d stdout %q stderr %q",
					c.Args, code, stdout, stderr, c.Code, c.Stdout, c.Stderr)
			}
		})
	}
}

func TestJaroMatchesStrsim(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want float64
	}{
		{"", "", 1},
		{"", "a", 0},
		{"a", "a", 1},
		{"a", "b", 0},
		{"martha", "marhta", 0.9444444444444445},
		{"dixon", "dicksonx", 0.7666666666666666},
		{"verison", "version", 0.9523809523809524},
	} {
		if got := jaro(c.a, c.b); math.Abs(got-c.want) > 1e-12 {
			t.Errorf("jaro(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
