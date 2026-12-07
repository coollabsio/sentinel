package logarchive

import (
	"bytes"
	"testing"
)

func ts(t *testing.T, text string) Timestamp {
	t.Helper()
	at, ok := parseTimestamp(text)
	if !ok {
		t.Fatalf("cannot parse %q", text)
	}
	return at
}

func TestComparesTrimmedFractionsNumerically(t *testing.T) {
	less := func(a, b string) {
		if ts(t, a).Compare(ts(t, b)) >= 0 {
			t.Errorf("%s !< %s", a, b)
		}
	}
	equal := func(a, b string) {
		if ts(t, a) != ts(t, b) {
			t.Errorf("%s != %s", a, b)
		}
	}
	less("2026-10-27T10:15:30.1Z", "2026-10-27T10:15:30.100000001Z")
	equal("2026-10-27T10:15:30.1Z", "2026-10-27T10:15:30.100000000Z")
	less("2026-10-27T10:15:30Z", "2026-10-27T10:15:30.000000001Z")
	less("2026-10-27T10:15:30.9Z", "2026-10-27T10:15:31Z")
	equal("2026-10-27T12:15:30.5+02:00", "2026-10-27T10:15:30.5Z")
	if _, ok := parseTimestamp("not-a-time"); ok {
		t.Error("parsed not-a-time")
	}
}

// Cases where Go's time.Parse and the Rust time crate disagree; the port
// follows the Rust crate.
func TestParsesLikeTheRustTimeCrate(t *testing.T) {
	for text, want := range map[string]string{
		"2026-10-27t10:15:30z":               "2026-10-27T10:15:30.000000000Z",
		"2026-10-27_10:15:30Z":               "2026-10-27T10:15:30.000000000Z",
		"2026-10-27T10:15:30.1234567891234Z": "2026-10-27T10:15:30.123456789Z",
		"2026-12-31T23:59:60Z":               "2026-12-31T23:59:59.999999999Z",
		"2027-01-01T01:59:60+02:00":          "2026-12-31T23:59:59.999999999Z",
		"2026-10-27T10:15:30-00:30":          "2026-10-27T10:45:30.000000000Z",
	} {
		if got := ts(t, text).String(); got != want {
			t.Errorf("%s -> %s, want %s", text, got, want)
		}
	}
	for _, bad := range []string{
		"2026-10-27T10:15:60Z", "2026-02-29T10:15:30Z", "2026-10-27T24:00:00Z",
		"2026-10-27T10:15:30.Z", "2026-10-27T10:15:30+24:00", "2026-10-27T10:15:30+01:60",
		"2026-10-27T10:15:30", "2026-10-27T10:15:30Zx", "26-10-27T10:15:30Z", "",
	} {
		if _, ok := parseTimestamp(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestFormatsFixedWidthUtc(t *testing.T) {
	for text, want := range map[string]string{
		"2026-10-27T10:15:30.1Z":              "2026-10-27T10:15:30.100000000Z",
		"2026-10-27T12:15:30.123456789+02:00": "2026-10-27T10:15:30.123456789Z",
		"2026-01-02T03:04:05Z":                "2026-01-02T03:04:05.000000000Z",
	} {
		if got := ts(t, text).String(); got != want {
			t.Errorf("%s -> %s, want %s", text, got, want)
		}
	}
}

func lines(records []record) []string {
	var out []string
	for _, r := range records {
		out = append(out, string(r.line()))
	}
	return out
}

func TestParsesADockerFrame(t *testing.T) {
	got := lines(parseChunk([]byte("2026-10-27T10:15:30.1Z hello world\n"), now()))
	if len(got) != 1 || got[0] != "2026-10-27T10:15:30.100000000Z hello world\n" {
		t.Fatalf("%q", got)
	}
}

func TestTerminatesAPartialFrame(t *testing.T) {
	got := lines(parseChunk([]byte("2026-10-27T10:15:30.1Z partial"), now()))
	if got[0] != "2026-10-27T10:15:30.100000000Z partial\n" {
		t.Fatalf("%q", got)
	}
}

func TestUntimestampedPiecesInheritThePreviousTimestamp(t *testing.T) {
	got := lines(parseChunk([]byte("no stamp\n2026-10-27T10:15:30.5Z a\ncontinued\n"), ts(t, "2026-10-27T09:00:00Z")))
	want := []string{
		"2026-10-27T09:00:00.000000000Z no stamp\n",
		"2026-10-27T10:15:30.500000000Z a\n",
		"2026-10-27T10:15:30.500000000Z continued\n",
	}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestWritesTheExitMarker(t *testing.T) {
	at := ts(t, "2026-10-27T10:15:30.123456789Z")
	if got := exitMarker(at, 3, false); !bytes.Equal(got, []byte("2026-10-27T10:15:30.123456789Z [coolify] Container exited with code 3\n")) {
		t.Errorf("%q", got)
	}
	if got := exitMarker(at, 137, true); !bytes.Equal(got, []byte("2026-10-27T10:15:30.123456789Z [coolify] Container exited with code 137, OOM killed\n")) {
		t.Errorf("%q", got)
	}
}

func TestResumesFromTheLastLine(t *testing.T) {
	tail := []byte("ill line\n" +
		"2026-10-27T10:15:30.100000000Z a\n" +
		"2026-10-27T10:15:31.000000000Z [coolify] Container exited with code 0\n")
	if at, ok := resumePoint(tail); !ok || at != ts(t, "2026-10-27T10:15:31Z") {
		t.Errorf("resume point = %v, %v", at, ok)
	}
	if _, ok := resumePoint([]byte("no stamp\n")); ok {
		t.Error("resume point in an unstamped line")
	}
	if _, ok := resumePoint(nil); ok {
		t.Error("resume point in an empty tail")
	}
}

func TestConvertsUnixNanos(t *testing.T) {
	if got := timestampFromUnixNanos(1_793_096_130_500_000_000); got != ts(t, "2026-10-27T10:15:30.5Z") {
		t.Errorf("%v", got)
	}
	if got := timestampFromUnixNanos(-1); got != (Timestamp{secs: -1, nanos: 999_999_999}) {
		t.Errorf("%+v", got)
	}
}
