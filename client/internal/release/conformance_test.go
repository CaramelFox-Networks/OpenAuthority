package release

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/caramelfox-networks/openauthority/client/internal/dnssec"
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

func TestCoverageVectors(t *testing.T) {
	var v struct {
		Certificates []struct{ Name, PEM string }
		Cases        []struct {
			Name, Certificate string
			Entries           []Entry
			Problem           *string
		}
	}
	readJSON(t, "../../../conformance/coverage.json", &v)
	ders := map[string][]byte{}
	for _, c := range v.Certificates {
		ders[c.Name] = der(t, c.PEM)
	}
	for _, c := range v.Cases {
		want := ""
		if c.Problem != nil {
			want = *c.Problem
		}
		if got := CoverageProblem(ders[c.Certificate], c.Entries); got != want {
			t.Errorf("%s: got %q, want %q", c.Name, got, want)
		}
	}
	if len(v.Cases) < 50 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
}

func TestEvidenceBindingVectors(t *testing.T) {
	var v struct {
		Entry Entry
		Cases []struct {
			Name        string
			Document    dnssec.Evidence
			Fingerprint string `json:"fingerprint_sha512"`
			Problem     *string
		}
	}
	readJSON(t, "../../../conformance/evidence-binding.json", &v)
	for _, c := range v.Cases {
		want := ""
		if c.Problem != nil {
			want = *c.Problem
		}
		if got := evidenceBindingProblem(&c.Document, v.Entry, c.Fingerprint); got != want {
			t.Errorf("%s: got %q, want %q", c.Name, got, want)
		}
	}
	if len(v.Cases) < 10 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
}

type certVectors struct {
	Certificates []struct{ Name, PEM string }
	Profiles     []struct {
		Name          string
		IPScope       string   `json:"ip_scope"`
		TrustPurposes []string `json:"trust_purposes"`
	}
	Subjects []struct {
		Name, PEM string
		Subject   *string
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
	for _, c := range v.Subjects {
		d := der(t, c.PEM)
		cert, err := x509.ParseCertificate(d)
		if err != nil {
			if c.Subject != nil {
				t.Errorf("%s: %v", c.Name, err)
			}
			continue
		}
		got, err := SubjectText(cert.RawSubject)
		if (err == nil) != (c.Subject != nil) || (err == nil && got != *c.Subject) {
			t.Errorf("%s: got %q %v, want %v", c.Name, got, err, c.Subject)
		}
		if !isPlainPEM(c.PEM, d) || !isPlainPEM(strings.TrimSuffix(c.PEM, "\n"), d) || isPlainPEM(c.PEM+"\n", d) {
			t.Errorf("%s: plain PEM", c.Name)
		}
	}
	if len(v.Subjects) < 25 {
		t.Fatalf("only %d subjects", len(v.Subjects))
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
