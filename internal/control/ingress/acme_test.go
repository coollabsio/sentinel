package ingress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/control/host"
)

func filledKey(b byte) tlsKey {
	var key tlsKey
	for i := range key {
		key[i] = b
	}
	return key
}

var (
	currentKey  = filledKey(1)
	previousKey = filledKey(2)
)

func TestResealedMovesOnlyRowsThatThePreviousKeyOpens(t *testing.T) {
	old, err := seal(previousKey, "app.example.com", []byte("private key"))
	if err != nil {
		t.Fatal(err)
	}
	moved, ok, err := resealed(currentKey, previousKey, "app.example.com", old)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if plain, err := open(currentKey, "app.example.com", moved); err != nil || string(plain) != "private key" {
		t.Fatalf("%q %v", plain, err)
	}

	current, _ := seal(currentKey, "app.example.com", []byte("private key"))
	if _, ok, err := resealed(currentKey, previousKey, "app.example.com", current); ok || err != nil {
		t.Fatalf("a current row must stay: %v %v", ok, err)
	}
	unknown, _ := seal(filledKey(3), "app.example.com", []byte("private key"))
	if _, ok, err := resealed(currentKey, previousKey, "app.example.com", unknown); ok || err != nil {
		t.Fatalf("an unknown row must stay: %v %v", ok, err)
	}
}

// selfSigned is a PEM certificate for name, valid from now on for a year.
func selfSigned(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rcgen self signed cert"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		DNSNames:     []string{name},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPlanReplacesAPendingRowWithACertificateButNotAnIssuedOne(t *testing.T) {
	certificatePEM := selfSigned(t, "a.example.com")
	state := func(name, status string) certificateState {
		return certificateState{host: name, certificatePEM: certificatePEM, status: status}
	}
	p := plan([]string{"a.example.com", "b.example.com"}, []certificateState{
		state("a.example.com", "pending"),
		state("b.example.com", "issued"),
	}, host.UnixSeconds())
	if !reflect.DeepEqual(p.replace, []string{"a.example.com"}) {
		t.Fatalf("replace %v", p.replace)
	}
}
