package push

import (
	"errors"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var (
	t1 = time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	t2 = time.Date(2026, 10, 4, 12, 1, 0, 0, time.UTC)
	t3 = time.Date(2026, 10, 4, 12, 2, 0, 0, time.UTC)
)

func statusError(status uint16, body string) error {
	return &StatusError{URL: "https://coolify.example/api/v1/sentinel/push", Status: status, Body: body}
}

func ptr[T any](v T) *T { return &v }

func TestStartsEmpty(t *testing.T) {
	var status SharedStatus
	if got := status.Snapshot(); !reflect.DeepEqual(got, Status{}) {
		t.Fatalf("got %+v", got)
	}
}

func TestFailureRecordsErrorStatusCodeAndCounts(t *testing.T) {
	var status SharedStatus

	RecordAttempt(&status, t1, statusError(401, "Unauthenticated."))
	s := status.Snapshot()
	want := Status{
		LastAttemptAt:       ptr(t1),
		LastStatus:          ptr(uint16(401)),
		LastError:           ptr("push to https://coolify.example/api/v1/sentinel/push returned 401: Unauthenticated."),
		ConsecutiveFailures: 1,
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %+v", s)
	}

	// A non-HTTP failure has no status code, and the counter keeps climbing.
	RecordAttempt(&status, t2, &IOError{Err: errors.New("disk gone")})
	s = status.Snapshot()
	want = Status{
		LastAttemptAt:       ptr(t2),
		LastError:           ptr("io: disk gone"),
		ConsecutiveFailures: 2,
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %+v", s)
	}
}

func TestSuccessResetsErrorStatusAndCounter(t *testing.T) {
	var status SharedStatus
	RecordAttempt(&status, t1, statusError(500, "boom"))
	RecordAttempt(&status, t2, statusError(502, "bad gateway"))

	RecordAttempt(&status, t3, nil)

	want := Status{LastAttemptAt: ptr(t3), LastSuccessAt: ptr(t3)}
	if got := status.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}

	// LastSuccessAt survives a later failure.
	RecordAttempt(&status, t3, statusError(503, ""))
	if got := status.Snapshot().LastSuccessAt; got == nil || !got.Equal(t3) {
		t.Fatalf("got %v", got)
	}
}

func TestErrorIsTruncatedToMaxChars(t *testing.T) {
	var status SharedStatus
	// Multi-byte chars: truncation must count chars, not bytes.
	body := strings.Repeat("é", MaxErrorChars*2)

	RecordAttempt(&status, t1, statusError(413, body))

	message := *status.Snapshot().LastError
	if n := utf8.RuneCountInString(message); n != MaxErrorChars {
		t.Fatalf("got %d chars", n)
	}
	if !strings.HasPrefix(message, "push to https://coolify.example") {
		t.Fatal(message)
	}
}

// The stored error carries the cause, so Coolify can tell connection
// refused, DNS and TLS apart.
func TestHttpErrorIncludesSourceChain(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + listener.Addr().String() + "/"
	listener.Close()

	_, err = http.Get(url)
	if err == nil {
		t.Fatal("expected an error")
	}
	message := ErrorMessage(httpError(url, err))

	if !strings.HasPrefix(message, "http: error sending request") {
		t.Fatal(message)
	}
	if !strings.Contains(strings.ToLower(message), "refused") {
		t.Fatalf("cause missing from %s", message)
	}
	if want := "http: error sending request for url (" + url + "): dial tcp "; !strings.HasPrefix(message, want) {
		t.Fatalf("got %q, want prefix %q", message, want)
	}
}

func TestErrorMessageSkipsCausesAlreadyInTheText(t *testing.T) {
	inner := errors.New("connection reset")
	err := &DockerError{Err: &IOError{Err: inner}}
	if got := ErrorMessage(err); got != "docker: io: connection reset" {
		t.Fatal(got)
	}
}
