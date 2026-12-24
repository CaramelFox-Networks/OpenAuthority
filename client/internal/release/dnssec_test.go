package release

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/dnssec"
)

func liveVerified(t *testing.T) *Verified {
	r := liveRelease(t)
	e, k := pinned(t)
	v, err := Verify(r, e, k, mustTime(r.Manifest.Checkpoint.Timestamp), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func liveEvidence(h string) ([]byte, error) { return os.ReadFile("testdata/evidence/" + h + ".json") }

// The live release's DNSSEC claims, validated from the evidence its checks recorded.
func TestLiveDNSSEC(t *testing.T) {
	v := liveVerified(t)
	if got := DNSSECProblems(v.Certificates, liveEvidence, dnssec.RootAnchors); len(got) != 0 {
		t.Fatal(got)
	}
	// Under another trust anchor, nothing is proven
	other := []dnssec.Anchor{{KeyTag: 1, Algorithm: 8, DigestType: 2, Digest: "00"}}
	got := DNSSECProblems(v.Certificates, liveEvidence, other)
	if len(got) != 2 || !strings.Contains(got[0], "but its evidence is invalid no root DNSKEY matches the trust anchor") {
		t.Fatal(got)
	}
	// Evidence that can't be fetched, or isn't what was hashed
	offline := func(string) ([]byte, error) { return nil, errors.New("offline") }
	if got := DNSSECProblems(v.Certificates, offline, dnssec.RootAnchors); len(got) != 2 || !strings.Contains(got[0], "not retrievable") {
		t.Fatal(got)
	}
	wrong := func(string) ([]byte, error) { return []byte("{}"), nil }
	if got := DNSSECProblems(v.Certificates, wrong, dnssec.RootAnchors); len(got) != 2 || !strings.Contains(got[0], "not retrievable") {
		t.Fatal(got)
	}
}

func claim(t *testing.T, edit func(c *Certificate)) string {
	t.Helper()
	v := liveVerified(t)
	c := v.Certificates[0]
	c.Entries = append([]Entry(nil), c.Entries...)
	c.DNSSEC.Domains = append([]DNSSECDomain(nil), c.DNSSEC.Domains...)
	edit(&c)
	got := DNSSECProblems([]Certificate{c}, liveEvidence, dnssec.RootAnchors)
	if len(got) == 0 {
		return ""
	}
	return got[0]
}

func TestDNSSECClaims(t *testing.T) {
	cases := []struct {
		edit func(c *Certificate)
		want string
	}{
		{func(c *Certificate) { c.DNSSEC.Domains = nil }, "does not list exactly the domains checked"},
		{func(c *Certificate) { c.DNSSEC.Status = "partial" }, "says partial where its domains make it proven"},
		{func(c *Certificate) {
			c.DNSSEC.Domains[0].Status, c.DNSSEC.Status = "unsigned", "none"
		}, "lists weak links for a unsigned domain"},
		{func(c *Certificate) {
			c.DNSSEC.Domains[0].Status, c.DNSSEC.Domains[0].WeakLinks, c.DNSSEC.Status = "unsigned", nil, "none"
		}, ""},
		{func(c *Certificate) { c.DNSSEC.Domains[0].WeakLinks = nil }, "its weak links are not the ones its evidence's chain shows"},
		{func(c *Certificate) {
			c.DNSSEC.Domains[0].Status, c.DNSSEC.Status = "weak", "none"
		}, "claimed weak, but its evidence is proven"},
		{func(c *Certificate) {
			for i, e := range c.Entries {
				if e.CheckType == "dns" {
					c.Entries[i].Details = "Verified"
				}
			}
		}, "not retrievable"},
	}
	for _, c := range cases {
		if got := claim(t, c.edit); (c.want == "" && got != "") || !strings.Contains(got, c.want) {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// Correctly signed answers that are not the evidence of the check that refers to them. Each case edits a
// live check's evidence document, or its log entry, and keeps the hash between them right.
func TestEvidenceOfAnotherCheck(t *testing.T) {
	cases := []struct {
		name string
		edit func(doc map[string]any, e *Entry, c *Certificate)
		want string
	}{
		{"untouched", func(map[string]any, *Entry, *Certificate) {}, ""},
		{"another domain's evidence", func(_ map[string]any, e *Entry, c *Certificate) {
			e.Target, c.DNSSEC.Domains[0].Domain = "victim.example", "victim.example"
		}, "victim.example: claimed proven, but its evidence is for a different check"},
		{"another domain's answers, relabelled", func(doc map[string]any, e *Entry, c *Certificate) {
			e.Target, c.DNSSEC.Domains[0].Domain, doc["domain"] = "victim.example", "victim.example", "victim.example"
		}, "victim.example: claimed proven, but its evidence is unsigned"},
		{"another certificate's record", func(_ map[string]any, _ *Entry, c *Certificate) {
			c.FingerprintSHA512 = strings.Repeat("ab", 64)
		}, "but its evidence expects another certificate"},
		{"an old answer replayed", func(_ map[string]any, e *Entry, _ *Certificate) {
			e.CheckedAt = iso(mustTime(e.CheckedAt).Add(30 * 24 * time.Hour))
		}, "but its evidence was not captured when the check was logged"},
	}
	for _, tc := range cases {
		c := liveVerified(t).Certificates[0]
		c.Entries = append([]Entry(nil), c.Entries...)
		c.DNSSEC.Domains = append([]DNSSECDomain(nil), c.DNSSEC.Domains...)
		last := &c.Entries[len(c.Entries)-1]
		raw, err := liveEvidence(EvidenceRef.FindStringSubmatch(last.Details)[1])
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		tc.edit(doc, last, &c)
		raw, _ = json.Marshal(doc)
		last.Details = "Verified [evidence sha256:" + sha256hex(raw) + "]"
		got := strings.Join(DNSSECProblems([]Certificate{c}, func(string) ([]byte, error) { return raw, nil }, dnssec.RootAnchors), "; ")
		if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Evidence documents that don't validate, built from a live one.
func TestAssessEvidence(t *testing.T) {
	raw, err := liveEvidence("b90d7b69d716a4091daaf5e0e0fe42d81fc73cb3834c150ca5f429b3f9a38e3b")
	if err != nil {
		t.Fatal(err)
	}
	assess := func(edit func(doc map[string]any)) (string, string) {
		var doc map[string]any
		json.Unmarshal(raw, &doc)
		edit(doc)
		b, _ := json.Marshal(doc)
		e, err := dnssec.ParseEvidence(b)
		if err != nil {
			t.Fatal(err)
		}
		s, d, _ := dnssec.Assess(e, dnssec.RootAnchors)
		return s, d
	}
	if s, d := assess(func(map[string]any) {}); s != "weak" && s != "proven" {
		t.Fatal(s, d)
	}
	if s, _ := assess(func(d map[string]any) { d["expected_record"] = "something else" }); s != "invalid" {
		t.Error(s)
	}
	if s, _ := assess(func(d map[string]any) { d["dnssec_chain"] = nil }); s != "no-chain" {
		t.Error(s)
	}
	if s, _ := assess(func(d map[string]any) { d["captured_at"] = "later" }); s != "invalid" {
		t.Error(s)
	}
	if s, d := assess(func(d map[string]any) { d["captured_at"] = "2020-01-01T00:00:00Z" }); s != "invalid" || !strings.Contains(d, "not valid at the check time") {
		t.Error(s, d)
	}
	if s, _ := assess(func(d map[string]any) {
		for _, r := range d["responses"].([]any) {
			r.(map[string]any)["response"] = "!!"
		}
	}); s != "invalid" {
		t.Error(s)
	}
	// Without a signed answer, only a chain that can be read and validates proves the zone signed
	for _, edit := range []func(d map[string]any){
		func(d map[string]any) { d["dnssec_chain"] = nil },
		func(d map[string]any) { d["captured_at"] = "later" },
		func(d map[string]any) { d["dnssec_chain"].([]any)[0].(map[string]any)["response"] = "AAAA" },
	} {
		if s, _ := assess(func(d map[string]any) { d["expected_record"] = "something else"; edit(d) }); s != "unsigned" {
			t.Error(s)
		}
	}
	if s, _ := assess(func(d map[string]any) {
		d["dnssec_chain"].([]any)[0].(map[string]any)["response"] = "AAAA"
	}); s != "invalid" {
		t.Error(s)
	}
	if _, err := dnssec.ParseEvidence([]byte("[")); err == nil {
		t.Error("bad JSON")
	}
}
