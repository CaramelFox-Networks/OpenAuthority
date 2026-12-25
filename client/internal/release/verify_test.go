package release

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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
	if _, err := Parse([]byte(`{"id": 1e999}`)); err == nil {
		t.Error("a number out of range parsed")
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
		{evidence(func(d []any) { d[0].(map[string]any)["pem"] = "-----BEGIN CERTIFICATE-----\n!!\n" }), "its certificate is not one plain PEM block"},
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

// A certificate that this client can't read is left out, and holds up nothing else. That is no way around the
// checks that don't need it read.
func TestUnreadableCertificates(t *testing.T) {
	trailing := func(c *fixtureCA) {
		der, _ := PEMToDER(c.PEM)
		c.setDER(append(der, 0))
	}
	type left struct {
		want string
		edit func(c *fixtureCA)
	}
	cases := []left{{"x509: trailing data", trailing}, {"its subject can't be written as text", func(c *fixtureCA) {
		// Go reads a subject with a string of an unknown type
		der, _ := PEMToDER(c.PEM)
		c.setDER(bytes.ReplaceAll(der, []byte("\x06\x03\x55\x04\x03\x0c"), []byte("\x06\x03\x55\x04\x03\x1c")))
	}}}
	// Every constraint that some parser could read in another way, whether Go reads it or not
	var v struct {
		Certificates []struct{ Name, PEM string }
		Cases        []struct{ Certificate, Problem string }
	}
	readJSON(t, "../../../conformance/coverage.json", &v)
	own := 0
	for _, c := range v.Cases {
		for _, cert := range v.Certificates {
			if cert.Name == c.Certificate && c.Problem == constraintsUnreadable {
				want := "" // (Go's own reason)
				if _, err := x509.ParseCertificate(der(t, cert.PEM)); err == nil {
					want = constraintsUnreadable
					own++
				}
				cases = append(cases, left{want, func(c *fixtureCA) { c.setDER(der(t, cert.PEM)) }})
			}
		}
	}
	if own < 5 || len(cases) < 30 {
		t.Fatal(own, len(cases))
	}
	for _, c := range cases {
		f := newFixture(t)
		c.edit(f.CAs[0])
		v, err := f.verify(t)
		if err != nil {
			t.Errorf("%s: %v", c.want, err)
			continue
		}
		if len(v.Certificates) != 1 || v.Certificates[0].CAID != 2 || len(v.Warnings) != 1 ||
			!strings.HasPrefix(v.Warnings[0], "CA 1 is left out: this client can't read its certificate (sha256 ") || !strings.Contains(v.Warnings[0], c.want) {
			t.Errorf("%s: %d CAs, %q", c.want, len(v.Certificates), v.Warnings)
		}
	}

	for _, c := range []struct {
		want string
		edit func(f *fixture)
	}{
		{"does not match its fingerprints", func(f *fixture) { f.CAs[0].Cert = map[string]any{"fingerprint_sha512": "00"} }},
		{"its evidence does not match evidence_sha256", func(f *fixture) { f.CAs[0].Cert = map[string]any{"evidence_sha256": "00"} }},
		{"its certificate is not one plain PEM block", func(f *fixture) { f.CAs[0].PEM += "\n\n" }},
		{"not eligible by its own evidence: in probation", func(f *fixture) { f.CAs[0].Entries[0]["checked_at"] = iso(f.AsOf.Add(-48 * time.Hour)) }},
		{"not eligible by its own evidence: certificate_added names another certificate", func(f *fixture) { f.CAs[0].Entries[0]["details"] = "Fingerprint: " + strings.Repeat("00", 32) }},
		{"contentHash is not", func(f *fixture) { f.EditManifest = func(m map[string]any) { m["contentHash"] = "00" } }},
		{"entry 1 belongs to another CA", func(f *fixture) { f.CAs[0].Entries[1]["ca_id"] = 7 }},
	} {
		f := newFixture(t)
		trailing(f.CAs[0])
		c.edit(f)
		expectProblem(t, f, c.want)
	}

	// All of them: a release that verifies, with nothing to install
	f := newFixture(t)
	trailing(f.CAs[0])
	trailing(f.CAs[1])
	if v, err := f.verify(t); err != nil || len(v.Certificates) != 0 || len(v.Warnings) != 2 {
		t.Error(v, err)
	}
}

// Text from a release can't move a terminal's cursor or start a line of its own.
func TestControlCharactersInMessages(t *testing.T) {
	const text = "x\x1b[2K\rVerified release\n"
	f := newFixture(t)
	f.CAs[0].Cert = map[string]any{"dnssec": map[string]any{"status": "proven", "domains": []any{map[string]any{
		"domain": "example.com", "status": "proven", "weak_links": []any{map[string]any{"zone": text, "problem": "p"}}}}}}
	v, err := f.verify(t)
	if err != nil || len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "Verified release") || strings.ContainsAny(v.Warnings[0], "\x1b\r\n") {
		t.Errorf("%v %+v", err, v)
	}
	f = newFixture(t)
	for _, e := range f.CAs[0].Entries[1:5] {
		e["target"], e["checked_at"] = text, iso(f.AsOf.Add(-100*time.Hour))
	}
	if _, err := f.verify(t); err == nil || !strings.Contains(err.Error(), "Verified release") || strings.ContainsAny(err.Error(), "\x1b\r\n") {
		t.Errorf("%+q", err)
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

// A CA the log makes eligible, whose certificate permits a name or range that nobody checked.
// What the manifest says of a certificate is what the certificate says: its subject stands above it in PEM
// bundles, where a line break would start another certificate.
func TestSubjectAndPEMForm(t *testing.T) {
	for _, c := range []struct {
		want string
		edit func(c *fixtureCA)
	}{
		{"subject is not its certificate's", func(c *fixtureCA) { c.Cert = map[string]any{"subject": "CN=Another"} }},
		{"subject is not its certificate's", func(c *fixtureCA) { c.Cert = map[string]any{"subject": c.Subject + "\n" + c.PEM} }},
		{"its certificate is not one plain PEM block", func(c *fixtureCA) { c.PEM += "\n" }},
		{"the release can't be read: unreadable time", func(c *fixtureCA) { c.Entries[2]["checked_at"] = "2026-11-31T00:00:00Z" }},
	} {
		f := newFixture(t)
		c.edit(f.CAs[0])
		expectProblem(t, f, c.want)
	}

	// A certificate whose own subject has a line break, stated as it is
	f := newFixture(t)
	d := makeCert(t, func(tmpl, _ *x509.Certificate) { tmpl.Subject.CommonName = "a\nb" })
	f.CAs[0].PEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})))
	f.CAs[0].Subject = "CN=a\nb"
	expectProblem(t, f, "its subject has a control character")
}

func TestNamesMustHaveBeenChecked(t *testing.T) {
	without := func(f *fixture, kind string) {
		var kept []map[string]any
		for _, e := range f.CAs[1].Entries {
			if e["check_type"] != kind {
				kept = append(kept, e)
			}
		}
		f.CAs[1].Entries = kept
	}
	f := newFixture(t)
	without(f, "whois")
	expectProblem(t, f, "CA 2: permitted IP range 192.0.2.0/24 has not passed a check")
	f = newFixture(t)
	without(f, "dns")
	expectProblem(t, f, "CA 2: permitted DNS name example.com has not passed a check")
	f = newFixture(t)
	f.CAs[0] = newCA(t, 1, "wider-dns", f.AsOf) // example.com and other.test
	expectProblem(t, f, "CA 1: permitted DNS name other.test has not passed a check")
	f = newFixture(t)
	f.CAs[0] = newCA(t, 1, "no-constraints", f.AsOf)
	expectProblem(t, f, "CA 1: it has no Name Constraints")
}

// A release can't loosen the rules it is judged by, nor state other ones.
func TestRulesArePinned(t *testing.T) {
	for _, change := range []map[string]any{
		{"minSuccessfulVerifications": 1}, {"probationaryPeriodDays": 0}, {"verificationStalenessHours": 100000},
		{"probationaryPeriodDays": 1e300}, {"probationaryPeriodDays": 8},
	} {
		f := newFixture(t)
		for k, v := range change {
			f.Rules[k] = v
		}
		expectProblem(t, f, "its rules are not the published ones")
	}
	f := newFixture(t)
	delete(f.Rules, "probationaryPeriodDays")
	expectProblem(t, f, "its rules are not the published ones (28 checks, 0 days, 48 hours)")

	// Judged by the published rules whatever it states: a CA two days old
	f = newFixture(t)
	f.Rules["probationaryPeriodDays"] = 0
	f.CAs[0].Entries[0]["checked_at"] = iso(f.AsOf.Add(-48 * time.Hour))
	expectProblem(t, f, "CA 1: not eligible by its own evidence: in probation")
}

// What is judged is what is hashed. encoding/json alone takes a key in another case, or with U+017F for an
// "s", for the field too: a failed check could be shown as a passed one with its leaf hash still right.
func TestKeysThatOnlyLookLikeAField(t *testing.T) {
	edit := func(f *fixture, change func(entry map[string]any)) {
		f.EditEvidence = func(doc map[string]any) {
			for _, e := range doc["entries"].([]any) {
				if e := e.(map[string]any); e["check_type"] == "dns" {
					change(e)
				}
			}
		}
	}
	for _, key := range []string{"Success", "SUCCESS", "\u017fuccess"} {
		f := newFixture(t)
		for _, e := range f.CAs[0].Entries {
			if e["check_type"] == "dns" {
				e["success"] = false
			}
		}
		edit(f, func(e map[string]any) { e[key] = true })
		expectProblem(t, f, "CA 1: not eligible by its own evidence")
	}
	f := newFixture(t)
	edit(f, func(e map[string]any) { e["Checked_At"] = iso(f.AsOf.Add(-1000 * time.Hour)) })
	if _, err := f.verify(t); err != nil {
		t.Errorf("a key that means nothing here: %v", err)
	}
	raw := string(newFixture(t).JSON())
	twice := strings.Replace(raw, `"check_type":"dns"`, `"check_type":"dns","check_type":"dns"`, 1)
	if _, err := Parse([]byte(twice)); err == nil || !strings.Contains(err.Error(), "appears twice") {
		t.Errorf("a repeated key: %v", err)
	}
}

func TestCAIDs(t *testing.T) {
	f := newFixture(t)
	f.CAs[1].Cert = map[string]any{"ca_id": 1}
	expectProblem(t, f, "two certificates have the same CA id")

	// Listed under the id of the CA it replaced
	f = newFixture(t)
	f.CAs[0].Cert = map[string]any{"ca_id": 3}
	expectProblem(t, f, "belongs to another CA")

	// A history the service doesn't write: CA 1 is added, with this certificate, after CA 3 replaced it
	f = newFixture(t)
	c := f.CAs[0]
	c.ID = 3
	c.Entries = append([]map[string]any{{"ca_id": 3, "check_type": "certificate_reenrolled", "target": "x", "success": true,
		"details": "Re-enrolled from CA 1 (fingerprint sha256 " + strings.Repeat("a", 64) + ").", "checked_at": iso(f.AsOf.Add(-250 * time.Hour))}}, c.Entries...)
	expectProblem(t, f, "CA 3: not eligible by its own evidence")

	// ...or CA 1 is re-enrolled from CA 3 in turn
	f = newFixture(t)
	c = f.CAs[0]
	c.ID = 3
	d, _ := PEMToDER(c.PEM)
	fp, other := sha256hex(d), strings.Repeat("a", 64)
	reenrolled := func(id, old int64, from, to string) map[string]any {
		return map[string]any{"ca_id": id, "check_type": "certificate_reenrolled", "target": "x", "success": true,
			"details":    fmt.Sprintf("Re-enrolled from CA %d (fingerprint sha256 %s). Fingerprint: %s", old, from, to),
			"checked_at": iso(f.AsOf.Add(-239 * time.Hour))}
	}
	superseded := func(id, by int64) map[string]any {
		return map[string]any{"ca_id": id, "check_type": "certificate_superseded", "target": "x", "success": true,
			"details": fmt.Sprintf("Superseded by CA %d (Fingerprint: x)", by), "checked_at": iso(f.AsOf.Add(-239 * time.Hour))}
	}
	c.Entries[0]["ca_id"] = 5 // (which CA 1 was re-enrolled from in the first place)
	c.Entries = append(append(c.Entries[:1:1], superseded(5, 1), reenrolled(1, 5, fp, fp),
		superseded(1, 3), superseded(3, 1), reenrolled(3, 1, fp, other), reenrolled(1, 3, other, fp)), c.Entries[1:]...)
	expectProblem(t, f, "CA 1 was enrolled more than once, or re-enrolled with a history of its own")
}

// The last check of a name counts for 48 hours.
func TestStaleCheck(t *testing.T) {
	f := newFixture(t)
	last := f.CAs[0].Entries[4]
	f.CAs[0].Entries = append(f.CAs[0].Entries[:1:1], last, f.CAs[0].Entries[5])
	last["checked_at"] = iso(f.AsOf.Add(-48 * time.Hour))
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	last["checked_at"] = iso(f.AsOf.Add(-49 * time.Hour))
	expectProblem(t, f, "CA 1: not eligible by its own evidence")
}

// A check dated after the checkpoint that covers it would stay fresh until then.
func TestEntriesDatedAhead(t *testing.T) {
	f := newFixture(t)
	last := func() map[string]any { return f.CAs[0].Entries[len(f.CAs[0].Entries)-2] }
	last()["checked_at"] = iso(f.AsOf.Add(5 * time.Minute))
	if _, err := f.verify(t); err != nil {
		t.Fatal(err)
	}
	last()["checked_at"] = iso(f.AsOf.Add(5*time.Minute + time.Millisecond))
	expectProblem(t, f, "CA 1: entry 4 is dated after the checkpoint that covers it")
}

func TestReenrolledHistory(t *testing.T) {
	// CA 3 was re-enrolled from CA 1: CA 1's entries are part of CA 3's evidence, but a check logged under
	// CA 1's id after that looked for the replaced certificate
	f := newFixture(t)
	old := f.CAs[0]
	f.CAs = f.CAs[1:]
	successor := newCA(t, 3, "dns-ip-excluded", f.AsOf)
	successor.Entries = nil
	successor.Entries = append(successor.Entries, old.Entries...)
	d, _ := PEMToDER(old.PEM)
	successor.Entries = append(successor.Entries,
		map[string]any{"ca_id": 1, "check_type": "certificate_superseded", "target": old.Subject, "success": true,
			"details": "Superseded by CA 3 (Fingerprint: x)", "checked_at": iso(f.AsOf.Add(-50 * time.Minute))},
		map[string]any{"ca_id": 3, "check_type": "certificate_reenrolled", "target": old.Subject, "success": true,
			"details": "Re-enrolled from CA 1 (fingerprint sha256 " + sha256hex(d) + "). Fingerprint: " +
				sha256hex(d), "checked_at": iso(f.AsOf.Add(-40 * time.Minute))},
		map[string]any{"ca_id": 3, "check_type": "dns", "target": "example.com", "success": true, "details": "Verified",
			"checked_at": iso(f.AsOf.Add(-30 * time.Minute))},
	)
	f.CAs = append(f.CAs, successor)
	superseded := successor.Entries[len(successor.Entries)-3]
	for _, details := range []string{"Superseded by CA 33 (Fingerprint: x)", ""} {
		was := superseded["details"]
		superseded["details"] = details
		expectProblem(t, f, "CA 3: not eligible by its own evidence: the log doesn't show CA 1 replaced once, by CA 3")
		superseded["details"] = was
	}
	own := successor.Entries[len(successor.Entries)-1]
	own["ca_id"] = 1
	expectProblem(t, f, "CA 3: not eligible by its own evidence")
	own["ca_id"] = 3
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
