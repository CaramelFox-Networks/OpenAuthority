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
	if s, _ := assess(func(d map[string]any) { d["expected_record"] = "something else" }); s != "unsigned" {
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
	}); s != "unsigned" {
		t.Error(s)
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
