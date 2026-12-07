package flux

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
)

func credentialErrorKind(t *testing.T, err error) CredentialErrorKind {
	t.Helper()
	var credentialErr *CredentialError
	if !errors.As(err, &credentialErr) {
		t.Fatalf("expected a credential error, got %v", err)
	}
	return credentialErr.Kind
}

func TestVerifiesBoundShortLivedEddsaCredentials(t *testing.T) {
	claims, err := testVerifier().Verify(credential(signingKey(), "dev-key", "server-1", 15*60, -1))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "server-1" || !slices.Equal(claims.Capabilities, []string{protocol.CapabilitySystemPing}) {
		t.Fatalf("%+v", claims)
	}
}

func TestRejectsWrongKeyIdSubjectAndExcessiveLifetime(t *testing.T) {
	verifier := testVerifier()
	key := signingKey()
	for _, c := range []struct {
		token string
		want  CredentialErrorKind
	}{
		{credential(key, "other", "server-1", 60, -1), CredentialKeyID},
		{credential(key, "dev-key", "server-1", 16*60, -1), CredentialLifetime},
		{credential(key, "dev-key", "server-1", 60, 30), CredentialClaimsInvalid},
	} {
		_, err := verifier.Verify(c.token)
		if got := credentialErrorKind(t, err); got != c.want {
			t.Errorf("%v, want %v", got, c.want)
		}
	}
}

func TestCredentialErrorsNameTheirKind(t *testing.T) {
	_, err := testVerifier().Verify("not-a-token")
	if err == nil || err.Error() != "invalid Flux credential: Format" {
		t.Fatal(err)
	}
}

func TestRefusesMalformedCredentials(t *testing.T) {
	key := signingKey()
	valid := credential(key, "dev-key", "server-1", 60, -1)
	parts := strings.Split(valid, ".")
	sign := func(header, claims string) string {
		input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519Sign(key, input))
	}
	for name, c := range map[string]struct {
		token string
		want  CredentialErrorKind
	}{
		"four parts":          {valid + ".x", CredentialFormat},
		"padded signature":    {parts[0] + "." + parts[1] + "." + parts[2] + "==", CredentialFormat},
		"wrong algorithm":     {sign(`{"alg":"HS256","kid":"dev-key"}`, `{}`), CredentialAlgorithm},
		"no key ID":           {sign(`{"alg":"EdDSA"}`, `{}`), CredentialKeyID},
		"null key ID":         {sign(`{"alg":"EdDSA","kid":null}`, `{}`), CredentialKeyID},
		"key names are exact": {sign(`{"ALG":"EdDSA","kid":"dev-key"}`, `{}`), CredentialFormat},
		"missing claim":       {sign(`{"alg":"EdDSA","kid":"dev-key"}`, `{"iss":"coolify-dev"}`), CredentialFormat},
		"tampered claims":     {parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." + parts[2], CredentialSignature},
	} {
		_, err := testVerifier().Verify(c.token)
		if got := credentialErrorKind(t, err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestAcceptsTheAdditionalRotationKey(t *testing.T) {
	previous := ed25519Key(9)
	verifier := testVerifier().WithAdditionalKey("old-key", publicKey(previous))
	if _, err := verifier.Verify(credential(previous, "old-key", "server-1", 60, -1)); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(credential(previous, "dev-key", "server-1", 60, -1)); credentialErrorKind(t, err) != CredentialSignature {
		t.Fatal(err)
	}
}

func TestRefusesWildcardOrEmptyCapabilities(t *testing.T) {
	for _, capabilities := range [][]string{{"*"}, {""}} {
		_, err := testVerifier().Verify(credential(signingKey(), "dev-key", "server-1", 60, -1, capabilities...))
		if credentialErrorKind(t, err) != CredentialClaimsInvalid {
			t.Fatal(err)
		}
	}
}
