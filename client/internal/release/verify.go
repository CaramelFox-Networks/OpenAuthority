// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/jcs"
	"github.com/caramelfox-networks/openauthority/client/internal/merkle"
)

// SupportedFormats are the release formats this client verifies.
var SupportedFormats = []int{4, 5}

// ClockSkew is how far in the future a release's checkpoint may be.
const ClockSkew = 5 * time.Minute

// Error is a release that does not verify; Problems lists every reason found.
type Error struct{ Problems []string }

func (e *Error) Error() string { return Printable(strings.Join(e.Problems, "; ")) }

// Verified is a release that verified. A certificate that this client can't read, so that it can't tell what the
// certificate permits, is left out of Certificates with a warning, and doesn't hold up the others. All that can be
// checked without reading it has been: the signatures and hashes that cover it, and its log entries.
type Verified struct {
	Release      *Release
	Checkpoint   Checkpoint
	Certificates []Certificate // with their PEM, DER and evidence entries
	Warnings     []string
}

// Parse reads a release: the `release` member of /api/export?format=json, or the release itself.
func Parse(data []byte) (*Release, error) {
	generic, err := jcs.Decode(data)
	if err != nil {
		return nil, err
	}
	top, ok := generic.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	if inner, ok := top["release"].(map[string]any); ok {
		top = inner
	}
	// What is judged must be what is hashed: both come from the canonical form, which is what the hashes and
	// signatures cover (a number JSON can write in more than one way, or more precisely than JCS, included)
	text, err := jcs.Canonical(top)
	if err != nil {
		return nil, fmt.Errorf("not a trust store release: %w", err)
	}
	var r Release
	r.raw = jcs.MustDecode(text).(map[string]any)
	if err := jcs.Into(r.raw, &r); err != nil {
		return nil, fmt.Errorf("not a trust store release: %w", err)
	}
	return &r, nil
}

// Raw is the release as decoded, for saving a copy of it.
func (r *Release) Raw() map[string]any { return r.raw }

func field(m any, path ...string) any {
	for _, k := range path {
		obj, ok := m.(map[string]any)
		if !ok {
			panic(problem("missing " + strings.Join(path, ".")))
		}
		v, ok := obj[k]
		if !ok {
			panic(problem("missing " + strings.Join(path, ".")))
		}
		m = v
	}
	return m
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func canonicalHash(v any) string {
	c, err := jcs.Canonical(v)
	if err != nil {
		panic(problem(err.Error()))
	}
	return sha256hex(c)
}

// Verify checks a release with the pinned keys, as of now, refusing one older than maxAge.
func Verify(r *Release, epochs *Epochs, keys *Keys, now time.Time, maxAge time.Duration) (v *Verified, err error) {
	defer func() {
		switch p := recover().(type) {
		case nil:
		case problem:
			v, err = nil, &Error{[]string{"the release can't be read: " + string(p)}}
		default:
			panic(p)
		}
	}()
	m := &r.Manifest
	if m.Type != "openauthority-trust-store-release" {
		return nil, &Error{[]string{"not a trust store release"}}
	}
	if !slices.Contains(SupportedFormats, m.ReleaseFormat) {
		return nil, &Error{[]string{fmt.Sprintf("release format %d is not supported (this client knows %v)", m.ReleaseFormat, SupportedFormats)}}
	}
	var problems []string
	rawManifest := field(r.raw, "manifest")
	msg := jcs.MustCanonical(rawManifest)
	cp := m.Checkpoint

	// The manifest, signed as its format requires
	if sha256hex(msg) != r.ManifestSHA256 {
		problems = append(problems, "manifestSha256 is not the SHA-256 of the manifest")
	}
	if m.ReleaseFormat >= 5 {
		if why := keys.hybridProblem(r.Signatures, msg); why != "" {
			problems = append(problems, "manifest: "+why)
		}
	} else if !keys.p256OK(r.Signature, msg) {
		problems = append(problems, "manifest: the P-256 signature does not verify with the pinned key")
	}
	// Its checkpoint, signed as its place relative to the pinned key transition requires
	problems = append(problems, checkpointProblems(field(rawManifest, "checkpoint"), cp, m.ReleaseFormat, keys, epochs.KeyTransition)...)

	if m.GeneratedAt != cp.Timestamp {
		problems = append(problems, "generatedAt is not the checkpoint's time")
	}
	if m.CertificateCount != len(m.Certificates) {
		problems = append(problems, "certificateCount does not match the certificates listed")
	}
	fps := make([]string, len(m.Certificates))
	for i, c := range m.Certificates {
		fps[i] = c.FingerprintSHA256
	}
	if !sort.SliceIsSorted(fps, func(i, j int) bool { return fps[i] < fps[j] }) || len(slices.Compact(slices.Clone(fps))) != len(fps) {
		problems = append(problems, "certificates are not sorted by fingerprint, or repeat")
	}
	ids := map[int64]bool{}
	for _, c := range m.Certificates {
		ids[c.CAID] = true
	}
	if len(ids) != len(m.Certificates) {
		problems = append(problems, "two certificates have the same CA id")
	}
	if m.Rules != PublishedRules {
		problems = append(problems, fmt.Sprintf("its rules are not the published ones (%d checks, %g days, %g hours)",
			m.Rules.MinSuccessfulVerifications, m.Rules.ProbationaryPeriodDays, m.Rules.VerificationStalenessHours))
	}
	asOf := mustTime(cp.Timestamp)
	if age := now.Sub(asOf); age > maxAge {
		problems = append(problems, fmt.Sprintf("the release is stale: its checkpoint is %.1fh old (at most %gh)", age.Hours(), maxAge.Hours()))
	}
	if asOf.Sub(now) > ClockSkew {
		problems = append(problems, "the release's checkpoint is in the future (check this machine's clock)")
	}

	rawEvidence, _ := r.raw["evidence"].([]any) // decoded from the same JSON as r.Evidence
	docs := map[string]int{}
	for i, d := range r.Evidence {
		docs[d.FingerprintSHA256] = i
	}
	if len(docs) != len(m.Certificates) {
		problems = append(problems, "there is not exactly one evidence document per certificate")
	}
	var out, all []Certificate
	var warnings []string
	for _, c := range m.Certificates {
		i, ok := docs[c.FingerprintSHA256]
		if !ok {
			problems = append(problems, fmt.Sprintf("CA %d: no evidence document", c.CAID))
			continue
		}
		c.PEM, c.Entries = r.Evidence[i].PEM, r.Evidence[i].Entries
		cant, why := certificateProblems(&c, rawEvidence[i], cp)
		for _, p := range why {
			problems = append(problems, fmt.Sprintf("CA %d: %s", c.CAID, p))
		}
		all = append(all, c)
		if cant != "" {
			warnings = append(warnings, fmt.Sprintf("CA %d is left out: this client can't read its certificate (sha256 %s): %q", c.CAID, c.FingerprintSHA256, cant))
		} else {
			out = append(out, c)
		}
	}
	if len(problems) == 0 && sha256hex([]byte(PEMBundle(all))) != m.ContentHash {
		problems = append(problems, "contentHash is not the SHA-256 of the PEM bundle")
	}
	if len(problems) > 0 {
		return nil, &Error{problems}
	}
	warnings = append(warnings, dnssecWarnings(out)...)
	for i, w := range warnings {
		warnings[i] = Printable(w)
	}
	return &Verified{Release: r, Checkpoint: cp, Certificates: out, Warnings: warnings}, nil
}

// checkpointProblems says why a release's checkpoint is not signed as docs/PROTOCOL.md §6.2 requires.
func checkpointProblems(raw any, cp Checkpoint, format int, keys *Keys, pinned *Transition) []string {
	var problems []string
	data := map[string]any{}
	for _, k := range []string{"tree_size", "root_hash", "timestamp", "previous_checkpoint_hash"} {
		data[k] = field(raw, k)
	}
	if canonicalHash(data) != cp.CheckpointHash {
		problems = append(problems, "the checkpoint hash does not match the checkpoint")
	}
	sth := jcs.MustCanonical(map[string]any{
		"version": "1.0.0", "treeSize": data["tree_size"], "rootHash": data["root_hash"],
		"timestamp": data["timestamp"], "previousSTH": data["previous_checkpoint_hash"],
	})
	p256OK := keys.p256OK(cp.Signature, sth)
	if format >= 5 {
		if why := keys.hybridProblem(cp.Signatures, sth); why != "" {
			problems = append(problems, "checkpoint: "+why)
		}
	}
	if pinned == nil {
		if format < 5 && !p256OK {
			problems = append(problems, "checkpoint: the P-256 signature does not verify with the pinned key")
		}
		return problems
	}
	tid := pinned.CheckpointID
	switch {
	case format < 5 && cp.ID >= tid:
		problems = append(problems, fmt.Sprintf("a P-256 release for checkpoint %d, at or after the key transition (%d)", cp.ID, tid))
	case format < 5:
		if !p256OK {
			problems = append(problems, "checkpoint: the P-256 signature does not verify with the pinned key")
		}
	case cp.ID < tid:
		problems = append(problems, fmt.Sprintf("a hybrid-signed checkpoint %d before the pinned key transition (%d)", cp.ID, tid))
	case cp.ID == tid:
		if cp.CheckpointHash != pinned.CheckpointHash {
			problems = append(problems, "the checkpoint is not the pinned key transition")
		}
		if !p256OK {
			problems = append(problems, "checkpoint: the key transition's P-256 signature does not verify")
		}
	case cp.Signature != nil && *cp.Signature != "":
		problems = append(problems, "checkpoint: signed with P-256 after the key transition")
	}
	return problems
}

// PEMToDER decodes a PEM certificate.
func PEMToDER(text string) ([]byte, error) {
	var b64 strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(line, "-----") {
			b64.WriteString(strings.TrimSpace(line))
		}
	}
	return base64.StdEncoding.DecodeString(b64.String())
}

// CanonicalEntry is the JCS text a log entry's leaf hash commits to.
func CanonicalEntry(raw any) []byte {
	obj := map[string]any{}
	for _, k := range []string{"ca_id", "check_type", "target", "details", "checked_at", "nonce", "tree_position"} {
		obj[k] = field(raw, k)
	}
	switch s := field(raw, "success").(type) {
	case bool:
		obj["success"] = s
	case json.Number:
		obj["success"] = s != "0"
	default:
		obj["success"] = false
	}
	return jcs.MustCanonical(obj)
}

// certificateProblems says why one release certificate is not backed by its evidence, and sets its DER. If the
// certificate is one that this client can't read, it says why (unreadable), and what could be checked regardless.
func certificateProblems(c *Certificate, rawDoc any, cp Checkpoint) (unreadable string, problems []string) {
	if canonicalHash(rawDoc) != c.EvidenceSHA256 {
		problems = append(problems, "its evidence does not match evidence_sha256")
	}
	der, err := PEMToDER(c.PEM)
	if err != nil {
		return "", append(problems, "its certificate is not one plain PEM block")
	}
	c.DER = der
	s512 := sha512.Sum512(der)
	if sha256hex(der) != c.FingerprintSHA256 || hex.EncodeToString(s512[:]) != c.FingerprintSHA512 {
		problems = append(problems, "its certificate does not match its fingerprints")
	}
	if !isPlainPEM(c.PEM, der) {
		problems = append(problems, "its certificate is not one plain PEM block")
	}
	cert, unreadable := readCertificate(der)
	if unreadable == "" {
		problems = append(problems, statementProblems(c, cert)...)
	}

	root, _ := hex.DecodeString(cp.RootHash)
	allowed := HistoryCAIDs(c.CAID, c.Entries)
	rawEntries, _ := field(rawDoc, "entries").([]any)
	for i, e := range c.Entries {
		pos := e.TreePosition
		leaf := merkle.LeafHash(CanonicalEntry(rawEntries[i]))
		p := e.InclusionProof
		switch {
		case e.CAID == nil || !allowed[*e.CAID]:
			problems = append(problems, fmt.Sprintf("entry %d belongs to another CA", pos))
		case hex.EncodeToString(leaf) != e.LeafHash:
			problems = append(problems, fmt.Sprintf("entry %d does not match its leaf hash", pos))
		case p == nil || p.LeafIndex == nil || p.TreeSize == nil || *p.LeafIndex != pos || *p.TreeSize != cp.TreeSize ||
			!merkle.VerifyInclusion(pos, cp.TreeSize, leaf, hexList(p.Path), root):
			problems = append(problems, fmt.Sprintf("entry %d is not proven in the checkpoint", pos))
		case mustTime(e.CheckedAt).After(mustTime(cp.Timestamp).Add(clockSkew)):
			// It would count as a fresh check until the time it gives
			problems = append(problems, fmt.Sprintf("entry %d is dated after the checkpoint that covers it", pos))
		}
	}
	if len(problems) > 0 {
		return unreadable, problems
	}
	// The rules the evidence is enough for: all but the total number of checks (rule 4), which needs the whole log
	rules := PublishedRules
	rules.MinSuccessfulVerifications = 0
	if ok, why := Eligibility(c.Entries, c.FingerprintSHA256, c.NotAfter, mustTime(cp.Timestamp), rules); !ok {
		return unreadable, []string{"not eligible by its own evidence: " + why}
	}
	if id := namedCA(c.Entries); id != c.CAID {
		return unreadable, []string{fmt.Sprintf("the entry that names its certificate is for CA %d", id)}
	}
	// The names it may issue for are the names that were checked
	if unreadable == "" {
		if why := CoverageProblem(der, c.Entries); why != "" {
			return "", []string{why}
		}
	}
	return unreadable, nil
}

// readCertificate reads a certificate, or says why this client can't: Go's parser refuses it, or it has a
// subject or Name Constraints in a form that this client doesn't know. Parsers differ on what they take, and
// change, so a certificate that the service read can be one of these. A certificate that can be read and breaks
// a rule is another matter: then the release is wrong.
func readCertificate(der []byte) (cert *x509.Certificate, unreadable string) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err.Error()
	}
	if _, err := SubjectText(cert.RawSubject); errors.Is(err, errSubject) {
		return nil, err.Error()
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidNameConstraints) {
			if _, _, err := parseNameConstraints(ext.Value); err != nil {
				return nil, constraintsUnreadable
			}
		}
	}
	return cert, ""
}

// statementProblems says what a release states of a certificate that the certificate doesn't bear out, and what
// the CA policy doesn't accept in it.
func statementProblems(c *Certificate, cert *x509.Certificate) []string {
	var problems []string
	for _, why := range []string{SelfSignedProblem(c.DER), KeyPolicyProblem(c.DER)} {
		if why != "" {
			problems = append(problems, "its certificate: "+why)
		}
	}
	scope, purposes := ScopeAndPurposes(c.DER)
	if c.IPScope != scope || !slices.Equal(c.TrustPurposes, purposes) {
		problems = append(problems, "its IP scope or trust purposes are not what its certificate says")
	}
	if subject, err := SubjectText(cert.RawSubject); err != nil {
		problems = append(problems, "its certificate: "+err.Error())
	} else if c.Subject != subject {
		problems = append(problems, "subject is not its certificate's")
	}
	if !mustTime(c.NotAfter).Truncate(time.Second).Equal(cert.NotAfter) { // X.509 times are whole seconds
		problems = append(problems, "not_after is not its certificate's")
	}
	return problems
}

func hexList(hs []string) [][]byte {
	out := make([][]byte, len(hs))
	for i, h := range hs {
		out[i], _ = hex.DecodeString(h)
	}
	return out
}

// PEMBundle is the PEM bundle a release's contentHash covers (as src/trust/release.ts
// buildPemBundle): each certificate, by fingerprint, after its Subject, Fingerprint and Trust lines.
func PEMBundle(certs []Certificate) string {
	sorted := slices.Clone(certs)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].FingerprintSHA256 < sorted[j].FingerprintSHA256 })
	parts := make([]string, len(sorted))
	for i, c := range sorted {
		trust := ""
		if c.TrustPurposes != nil {
			trust = "# Trust: " + strings.Join(c.TrustPurposes, ", ") + " (never code signing)\n"
		}
		parts[i] = fmt.Sprintf("# Subject: %s\n# Fingerprint: %s\n%s%s", CommentLine(c.Subject), c.FingerprintSHA256, trust, c.PEM)
	}
	return strings.Join(parts, "\n\n")
}

func weakText(links []WeakLink) string {
	parts := make([]string, len(links))
	for i, w := range links {
		parts[i] = w.Zone + ": " + w.Problem
	}
	return strings.Join(parts, "; ")
}

// dnssecWarnings are the weak links a release shows for its proven domains: at the TLD or root
// (which the domain's owner can't change), or in its own zones for evidence from before weak
// links were recorded.
func dnssecWarnings(certs []Certificate) []string {
	var out []string
	for _, c := range certs {
		for _, d := range c.DNSSEC.Domains {
			if d.Status == "proven" && len(d.WeakLinks) > 0 {
				out = append(out, fmt.Sprintf("CA %d %s: %s", c.CAID, d.Domain, weakText(d.WeakLinks)))
			}
		}
	}
	return out
}

// StateCheckpoint identifies a checkpoint.
type StateCheckpoint struct {
	ID             int64  `json:"id"`
	TreeSize       uint64 `json:"tree_size"`
	RootHash       string `json:"root_hash"`
	CheckpointHash string `json:"checkpoint_hash"`
	Timestamp      string `json:"timestamp"`
}

// Remember is the state entry for a checkpoint.
func Remember(cp Checkpoint) *StateCheckpoint {
	return &StateCheckpoint{cp.ID, cp.TreeSize, cp.RootHash, cp.CheckpointHash, cp.Timestamp}
}

// ConsistencyFunc fetches a consistency proof between two tree sizes.
type ConsistencyFunc func(oldSize, newSize uint64) ([][]byte, error)

// HistoryProblem says why this checkpoint can't follow the one installed last time, or "". With
// consistency, the log must provably extend the old tree.
func HistoryProblem(old *StateCheckpoint, cp Checkpoint, consistency ConsistencyFunc) (string, error) {
	if old == nil {
		return "", nil
	}
	if cp.TreeSize < old.TreeSize || cp.ID < old.ID {
		return fmt.Sprintf("the log went back: checkpoint %d (size %d) after checkpoint %d (size %d) last time",
			cp.ID, cp.TreeSize, old.ID, old.TreeSize), nil
	}
	if cp.ID == old.ID {
		if cp.CheckpointHash != old.CheckpointHash {
			return fmt.Sprintf("checkpoint %d is not the one seen last time", cp.ID), nil
		}
		return "", nil
	}
	if consistency == nil {
		return "", nil
	}
	proof, err := consistency(old.TreeSize, cp.TreeSize)
	if err != nil {
		return "", err
	}
	r1, _ := hex.DecodeString(old.RootHash)
	r2, _ := hex.DecodeString(cp.RootHash)
	if !merkle.VerifyConsistency(old.TreeSize, cp.TreeSize, r1, r2, proof) {
		return fmt.Sprintf("the log at size %d does not extend the one seen last time (size %d)", cp.TreeSize, old.TreeSize), nil
	}
	return "", nil
}

// Select applies the export filters (README, "How strict").
func Select(certs []Certificate, ipScope, dnssec, purpose string) []Certificate {
	var out []Certificate
	for _, c := range certs {
		if (ipScope == "any" || c.IPScope == "permitted" || c.IPScope == "excluded") &&
			(dnssec == "any" || c.DNSSEC.Status == "proven") &&
			(purpose == "any" || slices.Contains(c.TrustPurposes, "emailProtection")) {
			out = append(out, c)
		}
	}
	return out
}
