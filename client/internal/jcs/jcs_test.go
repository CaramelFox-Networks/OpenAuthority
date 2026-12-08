package jcs

import (
	"encoding/json"
	"os"
	"testing"
)

func TestConformance(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/jcs.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Input, Canonical string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		v, err := Decode([]byte(c.Input))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := Canonical(v)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(got) != c.Canonical {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, got, c.Canonical)
		}
	}
}

func TestErrors(t *testing.T) {
	if _, err := Decode([]byte(`{} {}`)); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := Decode([]byte(`{`)); err == nil {
		t.Error("bad JSON accepted")
	}
	if _, err := Canonical(json.Number("x")); err == nil {
		t.Error("bad number accepted")
	}
	if _, err := Canonical([]any{struct{}{}}); err == nil {
		t.Error("unknown type accepted")
	}
	if _, err := Canonical(map[string]any{"a": []any{json.Number("1e999")}}); err == nil {
		t.Error("infinite number accepted")
	}
	got := MustCanonical(map[string]any{"b": int64(2), "a": 1, "c": 1.5e-7, "d": false, "e": nil, "\u0001": "\u001f"})
	if want := `{"\u0001":"\u001f","a":1,"b":2,"c":1.5e-7,"d":false,"e":null}`; string(got) != want {
		t.Errorf("got %s want %s", got, want)
	}
	defer func() {
		if recover() == nil {
			t.Error("MustCanonical did not panic")
		}
	}()
	MustCanonical(struct{}{})
}
