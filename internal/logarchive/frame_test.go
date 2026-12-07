package logarchive

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func frame(stream byte, payload string) string {
	n := len(payload)
	return string([]byte{stream, 0, 0, 0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}) + payload
}

func messages(t *testing.T, stream string) []string {
	t.Helper()
	r := newFrameReader(strings.NewReader(stream))
	var out []string
	for {
		m, err := r.next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(m))
	}
}

// The demux follows bollard's NewlineLogOutputDecoder over a Unix socket.
func TestDemuxesLikeBollard(t *testing.T) {
	for name, tc := range map[string]struct {
		stream string
		want   []string
	}{
		"multiplexed frames": {frame(1, "a\n") + frame(2, "b\n"), []string{"a\n", "b\n"}},
		"empty frame":        {frame(1, ""), []string{""}},
		"raw lines":          {"2026 a\n2026 b\nc", []string{"2026 a\n", "2026 b\n", "c"}},
		"truncated header":   {frame(1, "a\n") + "\x01\x00\x00", []string{"a\n", "\x01\x00\x00"}},
		"truncated payload":  {frame(1, "a\n")[:8] + "a", []string{"a"}},
		"header only":        {frame(1, "abc")[:8], nil},
	} {
		got := messages(t, tc.stream)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") || len(got) != len(tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
