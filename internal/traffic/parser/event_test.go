package parser

import "testing"

func TestClassifiesStatus(t *testing.T) {
	for status, want := range map[uint16]StatusClass{204: S2xx, 301: S3xx, 404: S4xx, 503: S5xx, 101: Other} {
		if got := ClassifyStatus(status); got != want {
			t.Errorf("ClassifyStatus(%d) = %v, want %v", status, got, want)
		}
	}
}
