package flux

import (
	"errors"
	"testing"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

func TestMarshalJSONWritesLikeSerdeJson(t *testing.T) {
	got, err := serdejson.Marshal(map[string]any{
		"b": "<a&b>  ", "a": nonNil[string](nil), "c": optionalFloat(nil), "d": serdejson.Float64(3),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\"a\":[],\"b\":\"<a&b>  \",\"c\":null,\"d\":3.0}"; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

type strictInner struct {
	Value string `json:"value"`
}

type strictTarget struct {
	Required string            `json:"required"`
	Optional *string           `json:"optional"`
	Default  []string          `json:"default,default"`
	Count    uint32            `json:"count,default"`
	Nested   strictInner       `json:"nested,default"`
	Map      map[string]string `json:"map,default"`
	Flat     strictInner       `json:",flatten"`
}

func TestDecodeStrictFollowsSerde(t *testing.T) {
	var target strictTarget
	if err := decodeStrict([]byte(`{"required":"r","optional":null,"value":"flat","unknown":[1],"count":7}`), &target); err != nil {
		t.Fatal(err)
	}
	if target.Required != "r" || target.Optional != nil || target.Count != 7 || target.Flat.Value != "flat" {
		t.Fatalf("unexpected %+v", target)
	}
	for body, syntax := range map[string]bool{
		`{"required":"r"`:                true,
		`{"required":"r","value":"v"} x`: true,
		``:                               true,
		`{"value":"v"}`:                  false,
		`{"required":"r"}`:               false,
		`{"required":null,"value":"v"}`:  false,
		`{"required":"r","required":"s","value":"v"}`:     false,
		`{"required":"r","value":"v","value":"w"}`:        false,
		`{"required":"r","value":"v","count":-1}`:         false,
		`{"required":"r","value":"v","count":4294967296}`: false,
		`{"required":"r","value":"v","count":1.0}`:        false,
		`{"required":"r","value":"v","default":null}`:     false,
		`{"required":"r","value":"v","nested":{}}`:        false,
		`{"required":"r","value":"v","map":{"a":1}}`:      false,
		`["r"]`: false,
	} {
		err := decodeStrict([]byte(body), &strictTarget{})
		var decodeErr *jsonError
		if !errors.As(err, &decodeErr) || decodeErr.syntax != syntax {
			t.Errorf("%s: got %v (%T), want a syntax error: %v", body, err, err, syntax)
		}
	}
	// A repeated unknown key is not an error.
	if err := decodeStrict([]byte(`{"required":"r","value":"v","x":1,"x":2}`), &strictTarget{}); err != nil {
		t.Fatal(err)
	}
}
