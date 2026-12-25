package dnssec

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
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
				if strings.HasPrefix(c.Name, "unsigned answer in a zone") {
					if zone := v.signedZoneOf(c.QName); zone != "ca.test" || err == nil {
						t.Fatalf("signed zone %q, %v", zone, err)
					}
					return
				}
				if err == nil || err.Error() != c.Monitor.Detail {
					t.Fatalf("got %v, want %s", err, c.Monitor.Detail)
				}
			}
		})
	}
}

func TestTXTRecords(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/txt-records.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ExpectedRecord string `json:"expected_record"`
		Cases          []struct {
			Name, RData string
			Matches     bool
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		rdata, err := hex.DecodeString(c.RData)
		if err != nil {
			t.Fatal(err)
		}
		if got := TXTText(rdata) == v.ExpectedRecord; got != c.Matches {
			t.Errorf("%s: got %v", c.Name, got)
		}
	}
	if len(v.Cases) < 15 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
}

// evidenceOf is an evidence document with a vector's answer and chain, or without the DS of ca.test in it.
func evidenceOf(t *testing.T, c vector, withoutDS bool) *Evidence {
	msgs := decode(t, c.Messages)
	rrs, err := Records(msgs[0])
	if err != nil {
		t.Fatal(err)
	}
	record := ""
	for _, rr := range rrs {
		if rr.Type == TypeTXT && rr.Name == c.QName {
			record = TXTText(rr.RData)
		}
	}
	doc := map[string]any{"domain": "ca.test", "expected_record": record, "captured_at": time.Unix(c.At, 0).UTC().Format(time.RFC3339),
		"responses": []any{map[string]any{"url": "https://dns.google/dns-query", "query": c.QName, "ok": true, "response": c.Messages[0]}}}
	chain := []any{}
	for i, m := range c.Messages[1:] {
		if rrs, _ := Records(msgs[i+1]); withoutDS && len(rrs) > 0 && rrs[0].Type == TypeDS && rrs[0].Name == "ca.test" {
			continue
		}
		chain = append(chain, map[string]any{"response": m})
	}
	doc["dnssec_chain"] = chain
	raw, _ := json.Marshal(doc)
	var e Evidence
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

// Every vector as a whole evidence document. One signed only with an algorithm that the service can't check,
// below no zone that is proven signed, is no better than unsigned.
func TestAssess(t *testing.T) {
	for _, c := range vectors(t) {
		status, detail, _ := Assess(evidenceOf(t, c, false), c.Anchors)
		if status != c.Monitor.Status || detail != c.Monitor.Detail {
			t.Errorf("%s: got %s %s, want %s %s", c.Name, status, detail, c.Monitor.Status, c.Monitor.Detail)
		}
		want := "invalid" // a chain that leaves the DS out proves nothing
		if strings.HasPrefix(c.Name, "algorithm 16") {
			want = "unsupported"
		} else if strings.HasPrefix(c.Name, "unsigned") {
			want = "unsigned"
		}
		if status, detail, _ := Assess(evidenceOf(t, c, true), c.Anchors); status != want {
			t.Errorf("%s without a DS: got %s %s, want %s", c.Name, status, detail, want)
		}
	}
}

// Whole evidence documents: which answers count, and what the service can't check.
func TestEvidenceDocuments(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/dnssec-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Name, Verifier string
		Anchors        []Anchor
		Document       json.RawMessage
	}
	if err := json.Unmarshal(raw, &vs); err != nil || len(vs) < 12 {
		t.Fatal(err, len(vs))
	}
	for _, v := range vs {
		e, err := ParseEvidence(v.Document)
		if err != nil {
			t.Fatal(err)
		}
		if status, detail, _ := Assess(e, v.Anchors); status != v.Verifier {
			t.Errorf("%s: got %s %s, want %s", v.Name, status, detail, v.Verifier)
		}
	}
}

func TestAnswersWith(t *testing.T) {
	m := decode(t, vectors(t)[0].Messages)[0]
	q, record := "_openauthority.ca.test", "openauthority-ca-sha512="+strings.Repeat("ab", 64)
	if !answersWith(m, q, record) || answersWith(m, "ca.test", record) || answersWith(m, q, "x") {
		t.Fatal("the vector's own answer")
	}
	query := append([]byte(nil), m...)
	query[2] &= 0x7f
	if answersWith(query, q, record) {
		t.Error("a query is no answer")
	}
	for i := range len(m) - 1 {
		_ = answersWith(m[:i], q, record) // (without a panic)
	}
	if answersWith(m[:60], q, record) {
		t.Error("cut short")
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
