package release

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/jcs"
	"github.com/caramelfox-networks/openauthority/client/internal/merkle"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// signer holds test log keys.
type signer struct {
	p256 *ecdsa.PrivateKey
	ed   ed25519.PrivateKey
	ml   *mldsa65.PrivateKey
}

var testSigner = func() *signer {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	_, ml, _ := mldsa65.GenerateKey(rand.Reader)
	return &signer{p, ed, ml}
}()

func (s *signer) p256Sig(msg []byte) string {
	h := sha256.Sum256(msg)
	r, ss, _ := ecdsa.Sign(rand.Reader, s.p256, h[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	ss.FillBytes(raw[32:])
	return base64.StdEncoding.EncodeToString(raw)
}

func (s *signer) hybrid(msg []byte) map[string]any {
	ml := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.ml, msg, nil, false, ml); err != nil {
		panic(err)
	}
	return map[string]any{
		"ed25519":   base64.StdEncoding.EncodeToString(ed25519.Sign(s.ed, msg)),
		"ml-dsa-65": base64.StdEncoding.EncodeToString(ml),
	}
}

func (s *signer) epochs(transition *Transition) (*Epochs, *Keys) {
	spki, _ := x509.MarshalPKIXPublicKey(&s.p256.PublicKey)
	ml, _ := s.ml.Public().(*mldsa65.PublicKey).MarshalBinary()
	doc := map[string]any{
		"log_public_key": base64.StdEncoding.EncodeToString(spki),
		"log_keys": map[string]any{
			"ed25519":   base64.StdEncoding.EncodeToString(s.ed.Public().(ed25519.PublicKey)),
			"ml-dsa-65": base64.StdEncoding.EncodeToString(ml),
		},
	}
	if transition != nil {
		doc["key_transition"] = transition
	}
	raw, _ := json.Marshal(doc)
	e, k, err := ParseEpochs(raw)
	if err != nil {
		panic(err)
	}
	return e, k
}

// fixture builds a release: one CA per certificate, each with a passing history, in a log of
// their entries, signed by testSigner.
type fixture struct {
	AsOf         time.Time
	Format       int
	CheckpointID int64
	Transition   *Transition // the key transition the release is signed for (nil: none pinned)
	CAs          []*fixtureCA
	Rules        map[string]any

	// Hooks, to break the release in one place: before the checkpoint is signed, before the
	// manifest is signed, and after
	EditCheckpoint func(cp map[string]any)
	EditManifest   func(m map[string]any)
	EditRelease    func(r map[string]any)
	EditEvidence   func(map[string]any)
}

type fixtureCA struct {
	ID      int64
	PEM     string
	Subject string
	Entries []map[string]any // without tree positions, which the log assigns
	Cert    map[string]any   // manifest fields to override
}

func certPEM(t *testing.T, name string) string {
	var v certVectors
	readJSON(t, "../../../conformance/certificates.json", &v)
	for _, c := range v.Certificates {
		if c.Name == name {
			return c.PEM
		}
	}
	for _, c := range v.KeyPolicy {
		if c.Name == name {
			return c.PEM
		}
	}
	t.Fatalf("no certificate %s", name)
	return ""
}

var fixtureAsOf = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// newCA is a CA added 10 days before asOf, checked every 6 hours over the last day, and promoted. Its
// checks are of the names the certificates permit: example.com, and 192.0.2.0/24 for dns-ip-permitted.
func newCA(t *testing.T, id int64, certName string, asOf time.Time) *fixtureCA {
	pem := certPEM(t, certName)
	d, _ := PEMToDER(pem)
	fp := sha256.Sum256(d)
	cert, _ := x509.ParseCertificate(d)
	subject, err := SubjectText(cert.RawSubject)
	if err != nil {
		t.Fatal(err)
	}
	c := &fixtureCA{ID: id, PEM: pem, Subject: subject}
	add := func(kind, target, details string, at time.Time, ok bool) {
		c.Entries = append(c.Entries, map[string]any{
			"ca_id": id, "check_type": kind, "target": target, "success": ok, "details": details, "checked_at": iso(at),
		})
	}
	add("certificate_added", subject, fmt.Sprintf("Certificate added to trust store. Subject: %s, Fingerprint: %x", subject, fp), asOf.Add(-240*time.Hour), true)
	for i := 4; i >= 1; i-- {
		add("dns", "example.com", "Verified", asOf.Add(-time.Duration(i*6)*time.Hour), true)
	}
	if certName == "dns-ip-permitted" {
		add("whois", "192.0.2.0/24", "Verified", asOf.Add(-2*time.Hour), true)
	}
	add("certificate_promoted", subject, "Promoted to active", asOf.Add(-time.Hour), true)
	return c
}

// setDER gives the CA another certificate, which its log entries then name.
func (c *fixtureCA) setDER(der []byte) {
	old, _ := PEMToDER(c.PEM)
	c.PEM = strings.TrimSuffix(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "\n")
	for _, e := range c.Entries {
		e["details"] = strings.ReplaceAll(e["details"].(string), sha256hex(old), sha256hex(der))
	}
}

func newFixture(t *testing.T) *fixture {
	return &fixture{
		AsOf: fixtureAsOf, Format: 5, CheckpointID: 500,
		Transition: &Transition{CheckpointID: 100, CheckpointHash: "00"},
		CAs:        []*fixtureCA{newCA(t, 1, "dns-ip-excluded", fixtureAsOf), newCA(t, 2, "dns-ip-permitted", fixtureAsOf)},
		Rules:      map[string]any{"minSuccessfulVerifications": 28, "probationaryPeriodDays": 7, "verificationStalenessHours": 48},
	}
}

// pathFor is RFC 6962 PATH(m, D[n]).
func pathFor(leaves [][]byte, m int) [][]byte {
	if len(leaves) == 1 {
		return [][]byte{}
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	if m < k {
		return append(pathFor(leaves[:k], m), merkle.Root(leaves[k:]))
	}
	return append(pathFor(leaves[k:], m-k), merkle.Root(leaves[:k]))
}

func hexes(bs [][]byte) []any {
	out := []any{}
	for _, b := range bs {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

func canon(v any) []byte { return jcs.MustCanonical(roundTrip(v)) }

// roundTrip turns Go values into what JSON decoding gives (json.Number for numbers).
func roundTrip(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	out, err := jcs.Decode(raw)
	if err != nil {
		panic(err)
	}
	return out
}

// JSON builds the release.
func (f *fixture) JSON() []byte {
	// The log: every CA's entries, in order
	var all []map[string]any
	for _, c := range f.CAs {
		for _, e := range c.Entries {
			e["tree_position"] = len(all)
			if _, ok := e["nonce"]; !ok {
				e["nonce"] = fmt.Sprintf("%032x", len(all))
			}
			all = append(all, e)
		}
	}
	var leaves [][]byte
	for _, e := range all {
		leaves = append(leaves, merkle.LeafHash(CanonicalEntry(roundTrip(e))))
	}
	size := len(leaves)
	cp := map[string]any{
		"id": f.CheckpointID, "tree_size": size, "root_hash": hex.EncodeToString(merkle.Root(leaves)),
		"timestamp": iso(f.AsOf), "previous_checkpoint_hash": "ab",
	}
	if f.EditCheckpoint != nil {
		f.EditCheckpoint(cp)
	}
	cp["checkpoint_hash"] = fmt.Sprintf("%x", sha256.Sum256(canon(map[string]any{
		"tree_size": cp["tree_size"], "root_hash": cp["root_hash"], "timestamp": cp["timestamp"],
		"previous_checkpoint_hash": cp["previous_checkpoint_hash"],
	})))
	sth := canon(map[string]any{"version": "1.0.0", "treeSize": cp["tree_size"], "rootHash": cp["root_hash"],
		"timestamp": cp["timestamp"], "previousSTH": cp["previous_checkpoint_hash"]})
	cp["signature"], cp["signatures"] = nil, nil
	if f.Format < 5 || (f.Transition != nil && f.CheckpointID == f.Transition.CheckpointID) {
		cp["signature"] = testSigner.p256Sig(sth)
	}
	if f.Format >= 5 {
		cp["signatures"] = testSigner.hybrid(sth)
	}
	if f.Transition != nil && f.CheckpointID == f.Transition.CheckpointID && f.Transition.CheckpointHash == "00" {
		f.Transition.CheckpointHash = cp["checkpoint_hash"].(string)
	}

	var certs, evidence []any
	for _, c := range f.CAs {
		var entries []any
		for _, e := range c.Entries {
			pos := e["tree_position"].(int)
			withProof := map[string]any{"leaf_hash": hex.EncodeToString(leaves[pos]), "inclusion_proof": map[string]any{
				"leaf_index": pos, "tree_size": size, "path": hexes(pathFor(leaves, pos)),
			}}
			for k, v := range e {
				withProof[k] = v
			}
			entries = append(entries, withProof)
		}
		d, _ := PEMToDER(c.PEM)
		cert, err := x509.ParseCertificate(d)
		if err != nil { // (one that the client is to leave out)
			cert = &x509.Certificate{NotAfter: f.AsOf.AddDate(1, 0, 0)}
		}
		doc := map[string]any{"fingerprint_sha256": fmt.Sprintf("%x", sha256.Sum256(d)), "pem": c.PEM, "entries": entries}
		if f.EditEvidence != nil {
			f.EditEvidence(doc)
		}
		scope, purposes := ScopeAndPurposes(d)
		mc := map[string]any{
			"ca_id": c.ID, "subject": c.Subject, "fingerprint_sha256": doc["fingerprint_sha256"],
			"fingerprint_sha512": fmt.Sprintf("%x", sha512.Sum512(d)), "evidence_sha256": fmt.Sprintf("%x", sha256.Sum256(canon(doc))),
			"ip_scope": scope, "trust_purposes": purposes, "not_after": iso(cert.NotAfter),
			"dnssec": map[string]any{"status": "proven", "domains": []any{map[string]any{"domain": "example.com", "status": "proven"}}},
		}
		for k, v := range c.Cert {
			mc[k] = v
		}
		certs = append(certs, mc)
		evidence = append(evidence, doc)
	}
	// Sorted by fingerprint, as the service lists them
	for i := range certs {
		for j := i + 1; j < len(certs); j++ {
			if certs[j].(map[string]any)["fingerprint_sha256"].(string) < certs[i].(map[string]any)["fingerprint_sha256"].(string) {
				certs[i], certs[j] = certs[j], certs[i]
			}
		}
	}
	var bundle []Certificate
	for _, c := range certs {
		raw, _ := json.Marshal(c)
		var cc Certificate
		_ = json.Unmarshal(raw, &cc)
		for _, d := range evidence {
			if d.(map[string]any)["fingerprint_sha256"] == cc.FingerprintSHA256 {
				cc.PEM = d.(map[string]any)["pem"].(string)
			}
		}
		bundle = append(bundle, cc)
	}
	m := map[string]any{
		"type": "openauthority-trust-store-release", "version": "1.0.0", "release_format": f.Format,
		"canonicalization": "RFC8785-JCS", "checkpoint": cp, "generatedAt": cp["timestamp"],
		"certificateCount": len(certs), "certificates": certs, "rules": f.Rules,
		"contentHash": fmt.Sprintf("%x", sha256.Sum256([]byte(PEMBundle(bundle)))),
	}
	if f.EditManifest != nil {
		f.EditManifest(m)
	}
	msg := canon(m)
	r := map[string]any{"id": 1, "manifest": m, "manifestSha256": fmt.Sprintf("%x", sha256.Sum256(msg)), "evidence": evidence,
		"signature": nil, "signatures": nil}
	if f.Format >= 5 {
		r["signatures"] = testSigner.hybrid(msg)
		r["signatureAlgorithm"] = "Ed25519+ML-DSA-65"
	} else {
		r["signature"] = testSigner.p256Sig(msg)
		r["signatureAlgorithm"] = "ECDSA-P256-SHA256"
	}
	if f.EditRelease != nil {
		f.EditRelease(r)
	}
	out, err := json.Marshal(map[string]any{"release": r})
	if err != nil {
		panic(err)
	}
	return out
}

// verify builds and verifies the release an hour after its checkpoint.
func (f *fixture) verify(t *testing.T) (*Verified, error) {
	t.Helper()
	r, err := Parse(f.JSON())
	if err != nil {
		t.Fatal(err)
	}
	e, k := testSigner.epochs(f.Transition)
	return Verify(r, e, k, f.AsOf.Add(time.Hour), 48*time.Hour)
}
