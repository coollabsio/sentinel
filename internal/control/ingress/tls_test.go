package ingress

import (
	"bytes"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func tlsRequest(key, previous []byte) *controlv1.IngressReconcileRequest {
	return &controlv1.IngressReconcileRequest{Enabled: true, TlsEnabled: true, TlsKey: key, TlsPreviousKey: previous}
}

func TestValidateRequestChecksThePreviousTlsKey(t *testing.T) {
	key := bytes.Repeat([]byte{1}, keyLength)
	cases := []struct {
		request *controlv1.IngressReconcileRequest
		want    string
	}{
		{tlsRequest(key, nil), ""},
		{tlsRequest(key, bytes.Repeat([]byte{2}, keyLength)), ""},
		{tlsRequest(key, bytes.Repeat([]byte{2}, 16)), "The previous ingress TLS key is invalid."},
		{tlsRequest(key, key), "The previous ingress TLS key must differ from the current key."},
		{&controlv1.IngressReconcileRequest{Enabled: true, TlsPreviousKey: bytes.Repeat([]byte{2}, keyLength)}, "The previous ingress TLS key is invalid."},
	}
	for _, c := range cases {
		got := ""
		if err := validateTLSRequest(c.request); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}
