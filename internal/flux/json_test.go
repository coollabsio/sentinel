package flux

import (
	"errors"
	"math"
	"testing"
)

// The layouts of serde_json 1.0.151, checked against the crate.
func TestFormatFloatMatchesSerdeJson(t *testing.T) {
	for value, want := range map[float64]string{
		0:                    "0.0",
		math.Copysign(0, -1): "-0.0",
		1:                    "1.0",
		-2.5:                 "-2.5",
		12.75:                "12.75",
		1e15:                 "1000000000000000.0",
		1e16:                 "1e+16",
		123456789012345680:   "1.2345678901234568e+17",
		0.1:                  "0.1",
		0.00001:              "0.00001",
		0.000001:             "1e-6",
		0.0000012:            "1.2e-6",
		math.MaxFloat64:      "1.7976931348623157e+308",
		5e-324:               "5e-324",
		math.NaN():           "null",
		math.Inf(1):          "null",
		33.333333333333336:   "33.333333333333336",
		1234567890123456.7:   "1234567890123456.8",
		0.30000000000000004:  "0.30000000000000004",
	} {
		if got := formatFloat(value); got != want {
			t.Errorf("formatFloat(%v) = %s, want %s", value, got, want)
		}
	}
}

// Like String::from_utf8_lossy: one U+FFFD per maximal invalid subpart.
func TestLossyStringMatchesFromUtf8Lossy(t *testing.T) {
	for input, want := range map[string]string{
		"ok":                   "ok",
		"a\xffb":               "a�b",
		"\xe2\x82":             "�",
		"\xe2\x82a":            "�a",
		"\xf0\x9f\x98":         "�",
		"\xed\xa0\x80":         "���",
		"\xc0\xaf":             "��",
		"\xf4\x90\x80\x80":     "����",
		"\xe2\x82\xac\xff\xe2": "€��",
	} {
		if got := lossyString([]byte(input)); got != want {
			t.Errorf("lossyString(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestMarshalJSONWritesLikeSerdeJson(t *testing.T) {
	got, err := marshalJSON(map[string]any{
		"b": "<a&b>  ", "a": nonNil[string](nil), "c": optionalFloat(nil), "d": float64JSON(3),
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
