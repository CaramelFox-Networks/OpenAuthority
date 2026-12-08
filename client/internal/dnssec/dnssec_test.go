package dnssec

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type vector struct {
	Name     string
	At       int64
	QName    string
	Anchors  []Anchor
	Messages []string
	Monitor  struct {
		Status, Detail string
		WeakLinks      []WeakLink `json:"weak_links"`
	}
}

func vectors(t *testing.T) []vector {
	raw, err := os.ReadFile("../../../conformance/dnssec.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func decode(t *testing.T, ms []string) [][]byte {
	var out [][]byte
	for _, m := range ms {
		b, err := base64.StdEncoding.DecodeString(m)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func TestConformance(t *testing.T) {
	vs := vectors(t)
	if len(vs) < 20 {
		t.Fatalf("%d vectors", len(vs))
	}
	for _, c := range vs {
		t.Run(c.Name, func(t *testing.T) {
			msgs := decode(t, c.Messages)
			v, err := NewValidator(msgs, c.At, c.Anchors)
			if err != nil {
				t.Fatal(err)
			}
			switch c.Monitor.Status {
			case "unsigned":
				rrs, _ := Records(msgs[0])
				for _, rr := range rrs {
					if rr.Type == TypeRRSIG {
						t.Fatal("signed")
					}
				}
			case "proven", "weak":
				zone, err := v.Validate(c.QName, TypeTXT)
				if err != nil {
					t.Fatal(err)
				}
				if want := c.QName[strings.Index(c.QName, ".")+1:]; zone != want {
					t.Fatalf("signed by %s", zone)
				}
				links := v.WeakLinks(zone)
				if c.Monitor.WeakLinks == nil {
					c.Monitor.WeakLinks = []WeakLink{}
				}
				if !reflect.DeepEqual(links, c.Monitor.WeakLinks) {
					t.Fatalf("weak links %v, want %v", links, c.Monitor.WeakLinks)
				}
			default:
				_, err := v.Validate(c.QName, TypeTXT)
				if err == nil || err.Error() != c.Monitor.Detail {
					t.Fatalf("got %v, want %s", err, c.Monitor.Detail)
				}
			}
		})
	}
}

func TestMalformed(t *testing.T) {
	msgs := decode(t, vectors(t)[0].Messages)
	m := msgs[0]
	for i := range len(m) { // every truncation fails cleanly, without a panic
		if rrs, err := Records(m[:i]); err == nil && len(rrs) > 0 {
			t.Fatalf("truncated to %d bytes: %d records", i, len(rrs))
		}
	}
	if _, err := NewValidator([][]byte{{1, 2}}, 0, nil); err == nil {
		t.Error("short message")
	}
	// A compression loop, and a pointer cut short
	loop := append([]byte{0, 0, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 0xc0, 12)
	if _, err := Records(loop); err == nil {
		t.Error("compression loop")
	}
	if _, err := Records(append([]byte{0, 0, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 0xc0)); err == nil {
		t.Error("short pointer")
	}
	if _, err := Records(append([]byte{0, 0, 0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 0x40)); err == nil {
		t.Error("reserved label type")
	}
	if _, err := parseRRSIG(RR{RData: make([]byte, 10)}); err == nil {
		t.Error("short RRSIG")
	}
	if _, err := parseRRSIG(RR{RData: make([]byte, 19), msg: make([]byte, 19)}); err != nil {
		t.Error(err)
	}
	if _, err := parseRRSIG(RR{RData: append(make([]byte, 18), 5), msg: append(make([]byte, 18), 5)}); err == nil {
		t.Error("signer past the record")
	}
}

func TestPieces(t *testing.T) {
	if string(NameWire("Ca.Test.")) != "\x02ca\x04test\x00" || string(NameWire("")) != "\x00" {
		t.Error("NameWire")
	}
	if TXTText([]byte("\x05Ab Cd\x02eF\x09short")) != "abcdefshort" {
		t.Error(TXTText([]byte("\x05Ab Cd\x02eF\x09short")))
	}
	if DSDigest("x", []byte{1}, 3) != "" {
		t.Error("unknown digest type")
	}
	if !serialLE(0xfffffff0, 5) || serialLE(5, 0xfffffff0) {
		t.Error("serial arithmetic")
	}
	for alg, want := range map[int]string{1: "RSA/MD5 (alg 1)", 3: "DSA (alg 3)", 12: "GOST (alg 12)", 15: ""} {
		if got := Weakness([]byte{1, 1, 3, byte(alg), 0}); got != want {
			t.Errorf("alg %d: %q", alg, got)
		}
	}
	if got := Weakness([]byte{1, 1, 3, 8, 0}); got != "RSA key of 0 bits (alg 8)" {
		t.Error(got)
	}
	if got := Weakness([]byte{1, 1, 3, 8, 0, 0, 1, 3, 0xff}); got != "RSA key of 8 bits (alg 8)" {
		t.Error(got)
	}
	if !IsOwnZone("ca.test") || IsOwnZone("test") || IsOwnZone(".") {
		t.Error("IsOwnZone")
	}
	for _, c := range []struct {
		alg      int
		key, sig []byte
	}{{8, []byte{1}, nil}, {8, []byte{9, 1, 1}, nil}, {13, make([]byte, 64), make([]byte, 64)}, {13, nil, nil}, {15, nil, nil}, {16, nil, nil}, {99, nil, nil}} {
		if VerifySignature(c.alg, c.key, c.sig, nil) {
			t.Errorf("alg %d verified", c.alg)
		}
	}
	var e *Error = &Error{"x"}
	if e.Error() != "x" {
		t.Error("Error")
	}
	v, _ := NewValidator(nil, 0, nil)
	if _, err := v.Validate("a.test", TypeTXT); err == nil || err.Error() != "no 16 records for a.test" {
		t.Error(err)
	}
	if _, err := v.zoneKeys("x", 31); err == nil || err.Error() != "chain too deep" {
		t.Error(err)
	}
	if dot("") != "." {
		t.Error("dot")
	}
}
