package main

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// The startup errors of the Rust Flux for the same settings (Debug form).
func TestStartupErrorsPrintLikeTheRustFlux(t *testing.T) {
	keyError := func(value string) string {
		_, err := decodeKey(value)
		return debugError(err)
	}
	for value, want := range map[string]string{
		"bad":   "InvalidLastSymbol(2, 100)",
		"a+b":   "InvalidByte(1, 43)",
		"abcde": "InvalidLength(5)",
		"ab==":  "InvalidPadding",
		"AAAA":  `"a Flux signing public key must contain 32 bytes"`,
	} {
		if got := keyError(value); got != want {
			t.Errorf("%s: got %s, want %s", value, got, want)
		}
	}
	t.Setenv("FLUX_EMPTY", "")
	if _, err := required("FLUX_EMPTY"); debugError(err) != `"FLUX_EMPTY is empty"` {
		t.Errorf("got %s", debugError(err))
	}
	if _, err := required("FLUX_NOT_SET_ANYWHERE"); debugError(err) != "NotPresent" {
		t.Errorf("got %s", debugError(err))
	}
	t.Setenv("FLUX_ADDRESS", "localhost:7080")
	if _, err := socketAddress("FLUX_ADDRESS", ""); debugError(err) != "AddrParseError(Socket)" {
		t.Errorf("got %s", debugError(err))
	}
}

func TestHealthServesOnlyTheServerLikeTonicHealth(t *testing.T) {
	response, err := healthServer{}.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil || response.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatal(response, err)
	}
	_, err = healthServer{}.Check(context.Background(), &healthpb.HealthCheckRequest{Service: "control.v1.Agent"})
	if status.Code(err) != codes.NotFound || status.Convert(err).Message() != "service not registered" {
		t.Fatal(err)
	}
}
