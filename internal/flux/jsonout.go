package flux

import (
	"net/http"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

// The responses keep the bytes of serde_json (see serdejson), and the keys
// of an untyped object sorted (a Go map is encoded sorted, like a
// serde_json::Map).

func writeJSON(writer http.ResponseWriter, value any) {
	body, err := serdejson.Marshal(value)
	if err != nil {
		writeText(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(body)
}

func writeText(writer http.ResponseWriter, status int, message string) {
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(message))
}

func optionalFloat(value *float64) *serdejson.Float64 {
	if value == nil {
		return nil
	}
	converted := serdejson.Float64(*value)
	return &converted
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func nonNilMap(values map[string]string) map[string]string {
	if values == nil {
		return map[string]string{}
	}
	return values
}
