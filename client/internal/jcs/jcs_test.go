package jcs

import (
	"encoding/json"
	"os"
	"strings"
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

func TestDuplicateKeysAndNesting(t *testing.T) {
	for _, bad := range []string{`{"a":1,"a":1}`, `{"a":1,"\u0061":2}`, `[{"b":{"c":1,"c":2}}]`, `{"a":`, `[1,`, `[`, `{"a"}`, `{1:2}`, `[1}`, ``,
		`{"a":1}]`, strings.Repeat("[", 200) + strings.Repeat("]", 200)} {
		if v, err := Decode([]byte(bad)); err == nil {
			t.Errorf("%.40s decoded as %v", bad, v)
		}
	}
	for _, good := range []string{`{"a":1,"A":2}`, `[]`, `{}`, `null`, `"x"`, strings.Repeat("[", 100) + strings.Repeat("]", 100)} {
		if _, err := Decode([]byte(good)); err != nil {
			t.Errorf("%.40s: %v", good, err)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("MustDecode did not panic")
		}
	}()
	MustDecode([]byte("{"))
}

type inner struct {
	Success bool   `json:"success"`
	Skipped string `json:"-"`
}

type sample struct {
	Entries  []inner         `json:"entries,omitempty"`
	One      *inner          `json:"one"`
	Raw      json.RawMessage `json:"raw"`
	Any      map[string]any  `json:"any"`
	Untagged int
}

// A key counts only as it is written: encoding/json alone also takes "Success" and "ſuccess".
func TestInto(t *testing.T) {
	var s sample
	v := MustDecode([]byte(`{"entries":[{"success":false,"Success":true,"\u017fuccess":true,"-":"x"}],"Entries":[],"entrie\u017f":[],
		"one":{"SUCCESS":true},"ONE":{"success":true},"raw":{"Kept":1},"any":{"Kept":2},"Untagged":3,"":4}`))
	if err := Into(v, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) != 1 || s.Entries[0].Success || s.Entries[0].Skipped != "" || s.One == nil || s.One.Success || s.Untagged != 0 ||
		string(s.Raw) != `{"Kept":1}` || s.Any["Kept"] == nil {
		t.Errorf("got %+v", s)
	}
	for _, bad := range []string{`{"entries":{}}`, `{"one":[]}`, `[]`} {
		if err := Into(MustDecode([]byte(bad)), &s); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := Into(json.Number("1e999"), &s); err == nil {
		t.Error("a number JSON can't hold accepted")
	}
}
