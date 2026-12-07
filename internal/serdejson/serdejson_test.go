package serdejson

import (
	"math"
	"testing"
)

// The layouts of serde_json 1.0.151, checked against the crate.
func TestFormatFloatMatchesSerdeJson(t *testing.T) {
	for value, want := range map[float64]string{
		0:                    "0.0",
		math.Copysign(0, -1): "-0.0",
		1:                    "1.0",
		3:                    "3.0",
		-0.5:                 "-0.5",
		-2.5:                 "-2.5",
		12.75:                "12.75",
		21.25:                "21.25",
		1e15:                 "1000000000000000.0",
		1e16:                 "1e+16",
		123456789012345680:   "1.2345678901234568e+17",
		1.5e300:              "1.5e+300",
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
		if got := FormatFloat(value); got != want {
			t.Errorf("FormatFloat(%v) = %s, want %s", value, got, want)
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
		if got := LossyString([]byte(input)); got != want {
			t.Errorf("LossyString(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestMarshalWritesLikeSerdeJson(t *testing.T) {
	var none *Float64
	got, err := Marshal(map[string]any{
		"b": "<a&b>\u2028\u2029\b\f\x01\x7f", "a": []string{}, "c": none, "d": Float64(3),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\"a\":[],\"b\":\"<a&b>\u2028\u2029\\b\\f\\u0001\x7f\",\"c\":null,\"d\":3.0}"; string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
