package parser

import (
	"bytes"
	"os"
	"testing"
)

func fixtureLine(t *testing.T, name string, n int) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(data, []byte("\n"))[n]
}

func deref(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func mustParse(t *testing.T, parse func([]byte) (RequestEvent, bool), line []byte) RequestEvent {
	t.Helper()
	ev, ok := parse(line)
	if !ok {
		t.Fatal("line did not parse")
	}
	return ev
}

func eq[T comparable](t *testing.T, field string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", field, got, want)
	}
}
