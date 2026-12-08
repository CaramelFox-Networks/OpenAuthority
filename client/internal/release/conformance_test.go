package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/caramelfox-networks/openauthority/client/internal/jcs"
	"github.com/caramelfox-networks/openauthority/client/internal/merkle"
)

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func TestEligibilityConformance(t *testing.T) {
	var v struct {
		AsOf  string `json:"as_of"`
		Rules Rules
		Cases []struct {
			Name              string
			Entries           []Entry
			FingerprintSHA256 string `json:"fingerprint_sha256"`
			NotAfter          string `json:"not_after"`
			Expected          struct {
				Eligible      bool
				Status        string
				MonitorReason string `json:"monitor_reason"`
			}
		}
	}
	readJSON(t, "../../../conformance/eligibility.json", &v)
	asOf := mustTime(v.AsOf)
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		ok, why := Eligibility(c.Entries, c.FingerprintSHA256, c.NotAfter, asOf, v.Rules)
		if ok != c.Expected.Eligible || why != c.Expected.MonitorReason {
			t.Errorf("%s: got (%v, %q), want (%v, %q)", c.Name, ok, why, c.Expected.Eligible, c.Expected.MonitorReason)
		}
		if status, _ := Replay(c.Entries); status != c.Expected.Status {
			t.Errorf("%s: status %s, want %s", c.Name, status, c.Expected.Status)
		}
	}
}

func TestLogEntryConformance(t *testing.T) {
	var cases []struct {
		Entry     json.RawMessage
		Canonical string
		LeafHash  string `json:"leaf_hash"`
	}
	readJSON(t, "../../../conformance/log-entries.json", &cases)
	for i, c := range cases {
		raw, err := jcs.Decode(c.Entry)
		if err != nil {
			t.Fatal(err)
		}
		got := CanonicalEntry(raw)
		if string(got) != c.Canonical {
			t.Errorf("entry %d: got %s want %s", i, got, c.Canonical)
		}
		if h := hex.EncodeToString(merkle.LeafHash(got)); h != c.LeafHash {
			t.Errorf("entry %d: leaf hash %s want %s", i, h, c.LeafHash)
		}
	}
}

type certVectors struct {
	Certificates []struct{ Name, PEM string }
	Profiles     []struct {
		Name          string
		IPScope       string   `json:"ip_scope"`
		TrustPurposes []string `json:"trust_purposes"`
	}
	KeyPolicy []struct {
		Name, PEM string
		Problem   *string
	} `json:"key_policy"`
	PEMBundle struct {
		Certificates []struct {
			Certificate
			PEM string `json:"pem"`
		}
		ContentHash string `json:"content_hash"`
	} `json:"pem_bundle"`
}

func der(t *testing.T, pem string) []byte {
	t.Helper()
	d, err := PEMToDER(pem)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCertificateConformance(t *testing.T) {
	var v certVectors
	readJSON(t, "../../../conformance/certificates.json", &v)
	pems := map[string]string{}
	for _, c := range v.Certificates {
		pems[c.Name] = c.PEM
	}
	for _, p := range v.Profiles {
		scope, purposes := ScopeAndPurposes(der(t, pems[p.Name]))
		if scope != p.IPScope || !slices.Equal(purposes, p.TrustPurposes) {
			t.Errorf("%s: got %s %v, want %s %v", p.Name, scope, purposes, p.IPScope, p.TrustPurposes)
		}
	}
	for _, k := range v.KeyPolicy {
		want := ""
		if k.Problem != nil {
			want = *k.Problem
		}
		if got := KeyPolicyProblem(der(t, k.PEM)); got != want {
			t.Errorf("%s: got %q, want %q", k.Name, got, want)
		}
	}
	var certs []Certificate
	for _, c := range v.PEMBundle.Certificates {
		c.Certificate.PEM = c.PEM
		certs = append(certs, c.Certificate)
	}
	bundle := PEMBundle(certs)
	if h := sha256.Sum256([]byte(bundle)); hex.EncodeToString(h[:]) != v.PEMBundle.ContentHash {
		t.Errorf("PEM bundle hash %x, want %s", h, v.PEMBundle.ContentHash)
	}
}
