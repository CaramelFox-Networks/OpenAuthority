package release

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/epochs"
)

func pinned(t *testing.T) (*Epochs, *Keys) {
	e, k, err := ParseEpochs(epochs.KnownEpochs)
	if err != nil {
		t.Fatal(err)
	}
	return e, k
}

func liveRelease(t *testing.T) *Release {
	raw, err := os.ReadFile("testdata/live-release.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A release the production log published, verified with the keys pinned in the client.
func TestLiveRelease(t *testing.T) {
	r := liveRelease(t)
	e, k := pinned(t)
	at := mustTime(r.Manifest.Checkpoint.Timestamp).Add(time.Hour)
	v, err := Verify(r, e, k, at, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if v.Checkpoint.ID != 428 || len(v.Certificates) != 2 || v.Release.Manifest.ReleaseFormat != 5 {
		t.Fatalf("unexpected release %d %d", v.Checkpoint.ID, len(v.Certificates))
	}
	if len(v.Warnings) == 0 || !strings.Contains(v.Warnings[0], "net: ECDSA P-256 (alg 13)") {
		t.Errorf("warnings %v", v.Warnings)
	}
	// Stale, and from the future
	if _, err := Verify(r, e, k, at.Add(48*time.Hour), 48*time.Hour); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Errorf("stale release: %v", err)
	}
	if _, err := Verify(r, e, k, at.Add(-2*time.Hour), 48*time.Hour); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Errorf("future release: %v", err)
	}
	// One flipped bit in the manifest
	r.Manifest.Certificates[0].IPScope = "permitted"
	r.raw["manifest"].(map[string]any)["certificates"].([]any)[0].(map[string]any)["ip_scope"] = "permitted"
	_, err = Verify(r, e, k, at, 48*time.Hour)
	if err == nil || !strings.Contains(err.Error(), "manifestSha256") || !strings.Contains(err.Error(), "Ed25519 signature does not verify") {
		t.Errorf("tampered manifest: %v", err)
	}
}

func TestParse(t *testing.T) {
	for _, bad := range []string{`[]`, `{`, `{"manifest": 3}`, `{"evidence": "none"}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
	r, err := Parse([]byte(`{"manifest": {"type": "x"}}`))
	if err != nil || r.Raw()["manifest"] == nil {
		t.Fatal(err)
	}
}

func problems(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not a verification error: %v", err)
	}
	return e.Error()
}

func expectProblem(t *testing.T, f *fixture, want string) {
	t.Helper()
	_, err := f.verify(t)
	if err == nil {
		t.Fatalf("verified; want %q", want)
	}
	if got := problems(t, err); !strings.Contains(got, want) {
		t.Fatalf("got %q; want %q", got, want)
	}
}

func TestFixtureVerifies(t *testing.T) {
	f := newFixture(t)
	v, err := f.verify(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Certificates) != 2 || len(v.Certificates[0].DER) == 0 || len(v.Certificates[0].Entries) != 6 {
		t.Fatalf("%+v", v)
	}
	// Format 4, before the transition, and with no transition pinned
	f = newFixture(t)
	f.Format, f.CheckpointID = 4, 50
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	f.Transition = nil
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	// The transition checkpoint itself
	f = newFixture(t)
	f.CheckpointID = 100
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
}

func TestTransitionRules(t *testing.T) {
	f := newFixture(t)
	f.Format, f.CheckpointID = 4, 100
	expectProblem(t, f, "a P-256 release for checkpoint 100, at or after the key transition (100)")

	f = newFixture(t)
	f.CheckpointID = 99
	expectProblem(t, f, "a hybrid-signed checkpoint 99 before the pinned key transition (100)")

	f = newFixture(t)
	f.CheckpointID = 100
	f.EditRelease = func(r map[string]any) {
		cp := r["manifest"].(map[string]any)["checkpoint"].(map[string]any)
		cp["signature"] = nil
	}
	_, err := f.verify(t)
	if got := problems(t, err); !strings.Contains(got, "the key transition's P-256 signature does not verify") {
		t.Fatal(got)
	}

	f = newFixture(t)
	f.CheckpointID = 100
	f.Transition = &Transition{CheckpointID: 100, CheckpointHash: "ff"}
	expectProblem(t, f, "the checkpoint is not the pinned key transition")

	f = newFixture(t)
	f.EditCheckpoint = func(cp map[string]any) {}
	f.EditRelease = func(r map[string]any) {
		r["manifest"].(map[string]any)["checkpoint"].(map[string]any)["signature"] = testSigner.p256Sig([]byte("x"))
	}
	expectProblem(t, f, "signed with P-256 after the key transition")

	// A format 4 release whose checkpoint signature is wrong, with and without a pinned transition
	for _, tr := range []*Transition{nil, {CheckpointID: 100}} {
		f = newFixture(t)
		f.Format, f.CheckpointID, f.Transition = 4, 50, tr
		f.EditRelease = func(r map[string]any) {
			r["manifest"].(map[string]any)["checkpoint"].(map[string]any)["signature"] = "AAAA"
		}
		expectProblem(t, f, "checkpoint: the P-256 signature does not verify with the pinned key")
	}
}

func TestSignatures(t *testing.T) {
	f := newFixture(t)
	f.EditRelease = func(r map[string]any) { r["signatures"] = map[string]any{"ed25519": "AAAA"} }
	expectProblem(t, f, "manifest: no Ed25519 and ML-DSA-65 signatures")

	f = newFixture(t)
	f.EditRelease = func(r map[string]any) {
		s := r["signatures"].(map[string]any)
		s["ml-dsa-65"] = s["ed25519"]
	}
	expectProblem(t, f, "manifest: the ML-DSA-65 signature does not verify")

	f = newFixture(t)
	f.EditRelease = func(r map[string]any) {
		s := r["signatures"].(map[string]any)
		s["ed25519"] = "%%%"
	}
	expectProblem(t, f, "manifest: the Ed25519 signature does not verify")

	// The checkpoints API serves the signatures as JSON text
	f = newFixture(t)
	f.EditRelease = func(r map[string]any) {
		raw, _ := json.Marshal(r["signatures"])
		r["signatures"] = string(raw)
	}
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}

	f = newFixture(t)
	f.Format, f.CheckpointID = 4, 50
	f.EditRelease = func(r map[string]any) { r["signature"] = nil }
	expectProblem(t, f, "manifest: the P-256 signature does not verify with the pinned key")

	// Epochs without hybrid keys
	f = newFixture(t)
	r, _ := Parse(f.JSON())
	e, k := testSigner.epochs(f.Transition)
	k.Ed25519 = nil
	_, err := Verify(r, e, k, f.AsOf, 48*time.Hour)
	if !strings.Contains(problems(t, err), "known-epochs.json pins no hybrid keys") {
		t.Fatal(err)
	}
}

func TestManifestProblems(t *testing.T) {
	cases := []struct {
		edit func(m map[string]any)
		want string
	}{
		{func(m map[string]any) { m["type"] = "something else" }, "not a trust store release"},
		{func(m map[string]any) { m["release_format"] = 3 }, "release format 3 is not supported"},
		{func(m map[string]any) { m["generatedAt"] = "2026-01-01T00:00:00.000Z" }, "generatedAt is not the checkpoint's time"},
		{func(m map[string]any) { m["certificateCount"] = 3 }, "certificateCount does not match"},
		{func(m map[string]any) {
			c := m["certificates"].([]any)
			c[0], c[1] = c[1], c[0]
		}, "not sorted by fingerprint"},
		{func(m map[string]any) { m["contentHash"] = "00" }, "contentHash is not the SHA-256 of the PEM bundle"},
		{func(m map[string]any) { m["checkpoint"].(map[string]any)["root_hash"] = "00" }, "the checkpoint hash does not match"},
		{func(m map[string]any) { delete(m["checkpoint"].(map[string]any), "root_hash") }, "can't be read: missing root_hash"},
		{func(m map[string]any) { m["checkpoint"].(map[string]any)["timestamp"] = "yesterday" }, "can't be read: unreadable time"},
	}
	for _, c := range cases {
		f := newFixture(t)
		f.EditManifest = c.edit
		expectProblem(t, f, c.want)
	}
}

func TestEvidenceProblems(t *testing.T) {
	evidence := func(edit func(docs []any)) func(r map[string]any) {
		return func(r map[string]any) { edit(r["evidence"].([]any)) }
	}
	entry := func(docs []any, i int) map[string]any {
		return docs[0].(map[string]any)["entries"].([]any)[i].(map[string]any)
	}
	cases := []struct {
		edit func(r map[string]any)
		want string
	}{
		{evidence(func(d []any) { d[0].(map[string]any)["fingerprint_sha256"] = "00" }), "no evidence document"},
		{evidence(func(d []any) { d[0].(map[string]any)["pem"] = "-----BEGIN CERTIFICATE-----\n!!\n" }), "its certificate can't be read"},
		{evidence(func(d []any) { entry(d, 1)["target"] = "other.example" }), "entry 1 does not match its leaf hash"},
		{evidence(func(d []any) { entry(d, 1)["ca_id"] = 7 }), "entry 1 belongs to another CA"},
		{evidence(func(d []any) { entry(d, 1)["inclusion_proof"].(map[string]any)["leaf_index"] = 2 }), "entry 1 is not proven"},
		{evidence(func(d []any) { entry(d, 1)["inclusion_proof"] = nil }), "entry 1 is not proven"},
		{evidence(func(d []any) { entry(d, 1)["inclusion_proof"].(map[string]any)["path"] = []any{"00"} }), "entry 1 is not proven"},
		{evidence(func(d []any) { delete(entry(d, 1), "nonce") }), "can't be read: missing nonce"},
		{func(r map[string]any) { r["evidence"] = r["evidence"].([]any)[:1] }, "there is not exactly one evidence document"},
	}
	for _, c := range cases {
		f := newFixture(t)
		f.EditRelease = c.edit
		t.Run(c.want, func(t *testing.T) { expectProblem(t, f, c.want) })
	}
}

func TestCertificateProblems(t *testing.T) {
	cert := func(field string, v any) *fixture {
		f := newFixture(t)
		f.CAs[0].Cert = map[string]any{field: v}
		return f
	}
	expectProblem(t, cert("fingerprint_sha512", "00"), "does not match its fingerprints")
	expectProblem(t, cert("ip_scope", "unconstrained"), "IP scope or trust purposes are not what its certificate says")
	expectProblem(t, cert("trust_purposes", []string{"serverAuth"}), "IP scope or trust purposes")
	expectProblem(t, cert("not_after", "2030-01-01T00:00:00.000Z"), "not_after is not its certificate's")
	expectProblem(t, cert("evidence_sha256", "00"), "its evidence does not match evidence_sha256")

	// A key the policy refuses
	f := newFixture(t)
	f.CAs[0] = newCA(t, 1, "p256-sha256", f.AsOf)
	expectProblem(t, f, "its certificate: ECDSA P-256 keys are not accepted (use P-384)")

	// Not eligible by its own evidence: still in probation
	f = newFixture(t)
	f.CAs[0].Entries[0]["checked_at"] = iso(f.AsOf.Add(-48 * time.Hour))
	expectProblem(t, f, "not eligible by its own evidence: in probation")
}

func TestReenrolledHistory(t *testing.T) {
	// CA 3 was re-enrolled from CA 1: CA 1's entries are part of CA 3's evidence
	f := newFixture(t)
	old := f.CAs[0]
	f.CAs = f.CAs[1:]
	successor := newCA(t, 3, "dns-ip-excluded", f.AsOf)
	successor.Entries = nil
	successor.Entries = append(successor.Entries, old.Entries...)
	d, _ := PEMToDER(old.PEM)
	successor.Entries = append(successor.Entries,
		map[string]any{"ca_id": 1, "check_type": "certificate_superseded", "target": old.Subject, "success": true,
			"details": "Superseded by CA 3", "checked_at": iso(f.AsOf.Add(-50 * time.Minute))},
		map[string]any{"ca_id": 3, "check_type": "certificate_reenrolled", "target": old.Subject, "success": true,
			"details": "Re-enrolled from CA 1 (fingerprint sha256 " + strings.Repeat("a", 64) + "). Fingerprint: " +
				sha256hex(d), "checked_at": iso(f.AsOf.Add(-40 * time.Minute))},
		map[string]any{"ca_id": 3, "check_type": "dns", "target": "example.com", "success": true, "details": "Verified",
			"checked_at": iso(f.AsOf.Add(-30 * time.Minute))},
	)
	f.CAs = append(f.CAs, successor)
	v, err := f.verify(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Certificates {
		if ids := HistoryCAIDs(c.CAID, c.Entries); c.CAID == 3 && (!ids[1] || !ids[3] || len(ids) != 2) {
			t.Fatalf("history %v", ids)
		}
	}
}

func TestHistoryProblem(t *testing.T) {
	cp := Checkpoint{ID: 10, TreeSize: 20, RootHash: "aa", CheckpointHash: "h10"}
	if why, _ := HistoryProblem(nil, cp, nil); why != "" {
		t.Error(why)
	}
	old := Remember(Checkpoint{ID: 11, TreeSize: 21, CheckpointHash: "h11"})
	if why, _ := HistoryProblem(old, cp, nil); !strings.Contains(why, "the log went back") {
		t.Error(why)
	}
	old = Remember(Checkpoint{ID: 10, TreeSize: 20, CheckpointHash: "other"})
	if why, _ := HistoryProblem(old, cp, nil); why != "checkpoint 10 is not the one seen last time" {
		t.Error(why)
	}
	old = Remember(cp)
	if why, _ := HistoryProblem(old, cp, nil); why != "" {
		t.Error(why)
	}
	old = Remember(Checkpoint{ID: 9, TreeSize: 19, RootHash: "bb"})
	if why, _ := HistoryProblem(old, cp, nil); why != "" {
		t.Error(why)
	}
	if _, err := HistoryProblem(old, cp, func(a, b uint64) ([][]byte, error) { return nil, errors.New("offline") }); err == nil {
		t.Error("fetch error lost")
	}
	if why, _ := HistoryProblem(old, cp, func(a, b uint64) ([][]byte, error) { return [][]byte{{1}}, nil }); !strings.Contains(why, "does not extend") {
		t.Error(why)
	}
}

func TestSelect(t *testing.T) {
	certs := []Certificate{
		{CAID: 1, IPScope: "excluded", TrustPurposes: []string{"serverAuth"}, DNSSEC: DNSSEC{Status: "proven"}},
		{CAID: 2, IPScope: "unconstrained", TrustPurposes: []string{"serverAuth", "emailProtection"}, DNSSEC: DNSSEC{Status: "none"}},
		{CAID: 3, IPScope: "permitted", TrustPurposes: []string{"serverAuth", "emailProtection"}, DNSSEC: DNSSEC{Status: "partial"}},
	}
	ids := func(cs []Certificate) (out []int64) {
		for _, c := range cs {
			out = append(out, c.CAID)
		}
		return
	}
	for _, c := range []struct {
		scope, dnssec, purpose string
		want                   []int64
	}{
		{"any", "any", "any", []int64{1, 2, 3}},
		{"bounded", "any", "any", []int64{1, 3}},
		{"any", "proven", "any", []int64{1}},
		{"any", "any", "email", []int64{2, 3}},
	} {
		if got := ids(Select(certs, c.scope, c.dnssec, c.purpose)); len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%v: got %v want %v", c, got, c.want)
		}
	}
}

func TestParseEpochs(t *testing.T) {
	for _, bad := range []string{`[`, `{"log_public_key": "%%"}`, `{"log_public_key": "AAAA"}`,
		`{"log_public_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErVoA3JtWyNrsWX0Nw2iOKO0xKXlbZBnwDj/qIXp7ApMevGCK+kAKCaHmKL5XFpP/x5VuR0QnNDBIC7yyIIW/qg==", "log_keys": {"ed25519": "AAAA", "ml-dsa-65": "AAAA"}}`} {
		if _, _, err := ParseEpochs([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	e, k, err := ParseEpochs([]byte(`{"log_public_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErVoA3JtWyNrsWX0Nw2iOKO0xKXlbZBnwDj/qIXp7ApMevGCK+kAKCaHmKL5XFpP/x5VuR0QnNDBIC7yyIIW/qg=="}`))
	if err != nil || k.Ed25519 != nil || e.KeyTransition != nil {
		t.Fatal(err)
	}
}

func TestBool(t *testing.T) {
	var v struct{ A, B, C, D Bool }
	if err := json.Unmarshal([]byte(`{"A": true, "B": 1, "C": 0, "D": null}`), &v); err != nil || !v.A || !v.B || v.C || v.D {
		t.Fatal(v, err)
	}
	if err := json.Unmarshal([]byte(`{"A": "yes"}`), &v); err == nil {
		t.Fatal("string accepted")
	}
	if err := json.Unmarshal([]byte(`{"A": tru}`), &v); err == nil {
		t.Fatal("bad JSON accepted")
	}
}
