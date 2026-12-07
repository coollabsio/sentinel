package push

import (
	"bytes"
	"encoding/json"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

// The payload keeps the bytes of serde_json without `preserve_order`: every
// object is a serde_json::Map, so its keys are sorted (a Go map encodes
// sorted too).

// canonicalJSON re-encodes value as serde_json::to_value would: object keys
// sorted, number literals kept verbatim.
func canonicalJSON(value any) (json.RawMessage, error) {
	encoded, err := serdejson.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var generic any
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	return serdejson.Marshal(generic)
}
