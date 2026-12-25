// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package release verifies an OpenAuthority trust store release against pinned
// keys (docs/PROTOCOL.md §11.1). It is an independent implementation: it shares
// no code with the service or the monitor, and agrees with them through the
// conformance vectors.
package release

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

// Release is the `release` member of /api/export?format=json.
type Release struct {
	Manifest       Manifest        `json:"manifest"`
	ManifestSHA256 string          `json:"manifestSha256"`
	Signature      *string         `json:"signature"`
	Signatures     json.RawMessage `json:"signatures"`
	Evidence       []Evidence      `json:"evidence"`

	raw map[string]any // as decoded, for the hashes that cover it
}

// Manifest is the signed part of a release.
type Manifest struct {
	Type             string        `json:"type"`
	ReleaseFormat    int           `json:"release_format"`
	Checkpoint       Checkpoint    `json:"checkpoint"`
	GeneratedAt      string        `json:"generatedAt"`
	CertificateCount int           `json:"certificateCount"`
	Certificates     []Certificate `json:"certificates"`
	ContentHash      string        `json:"contentHash"`
	Rules            Rules         `json:"rules"`
}

// Checkpoint is a signed tree head.
type Checkpoint struct {
	ID                     int64           `json:"id"`
	TreeSize               uint64          `json:"tree_size"`
	RootHash               string          `json:"root_hash"`
	Timestamp              string          `json:"timestamp"`
	PreviousCheckpointHash *string         `json:"previous_checkpoint_hash"`
	CheckpointHash         string          `json:"checkpoint_hash"`
	Signature              *string         `json:"signature"`
	Signatures             json.RawMessage `json:"signatures"`
}

// Rules are the eligibility rules a release says it was built with (PublishedRules, or it doesn't verify).
type Rules struct {
	MinSuccessfulVerifications int     `json:"minSuccessfulVerifications"`
	ProbationaryPeriodDays     float64 `json:"probationaryPeriodDays"`
	VerificationStalenessHours float64 `json:"verificationStalenessHours"`
}

// Certificate is one CA in a release manifest.
type Certificate struct {
	CAID              int64    `json:"ca_id"`
	Subject           string   `json:"subject"`
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	FingerprintSHA512 string   `json:"fingerprint_sha512"`
	EvidenceSHA256    string   `json:"evidence_sha256"`
	IPScope           string   `json:"ip_scope"`
	TrustPurposes     []string `json:"trust_purposes"`
	NotAfter          string   `json:"not_after"`
	DNSSEC            DNSSEC   `json:"dnssec"`

	// From its evidence, once verified
	PEM     string  `json:"-"`
	DER     []byte  `json:"-"`
	Entries []Entry `json:"-"`
}

// DNSSEC is a CA's DNSSEC summary in a release.
type DNSSEC struct {
	Status  string         `json:"status"`
	Domains []DNSSECDomain `json:"domains"`
}

// DNSSECDomain is the DNSSEC status of one domain a CA proved control of.
type DNSSECDomain struct {
	Domain    string     `json:"domain"`
	Status    string     `json:"status"`
	WeakLinks []WeakLink `json:"weak_links,omitempty"`
}

// WeakLink is a zone in a DNSSEC chain that uses a weak algorithm.
type WeakLink struct {
	Zone    string `json:"zone"`
	Problem string `json:"problem"`
}

// Evidence is the evidence document for one CA: its certificate and log entries.
type Evidence struct {
	FingerprintSHA256 string  `json:"fingerprint_sha256"`
	PEM               string  `json:"pem"`
	Entries           []Entry `json:"entries"`
}

// Entry is a log entry.
type Entry struct {
	CAID           *int64          `json:"ca_id"`
	CheckType      string          `json:"check_type"`
	Target         string          `json:"target"`
	Success        Bool            `json:"success"`
	Details        string          `json:"details"`
	CheckedAt      string          `json:"checked_at"`
	Nonce          string          `json:"nonce"`
	TreePosition   uint64          `json:"tree_position"`
	LeafHash       string          `json:"leaf_hash"`
	InclusionProof *InclusionProof `json:"inclusion_proof"`
}

// InclusionProof proves an entry in a checkpoint's tree.
type InclusionProof struct {
	LeafIndex *uint64  `json:"leaf_index"`
	TreeSize  *uint64  `json:"tree_size"`
	Path      []string `json:"path"`
}

// Bool is a JSON true/false, or the 1/0 SQLite stores.
type Bool bool

// UnmarshalJSON accepts true, false, null and numbers (non-zero is true).
func (b *Bool) UnmarshalJSON(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case bool:
		*b = Bool(x)
	case float64:
		*b = x != 0
	case nil:
		*b = false
	default:
		return fmt.Errorf("success is not a boolean")
	}
	return nil
}

func ca(e Entry) int64 {
	if e.CAID == nil {
		return -1
	}
	return *e.CAID
}

// timeForm is the one form of time the log uses. Parsers differ on what else they take.
var timeForm = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$`)

// ParseTime parses the ISO 8601 times the log uses.
func ParseTime(s string) (time.Time, error) {
	if !timeForm.MatchString(s) {
		return time.Time{}, fmt.Errorf("%q is not a time as the log writes it", s)
	}
	return time.Parse(time.RFC3339Nano, s)
}

func mustTime(s string) time.Time {
	t, err := ParseTime(s)
	if err != nil {
		panic(problem(fmt.Sprintf("unreadable time %q", s)))
	}
	return t
}

// problem is a panic value carrying why a release can't be read; Verify recovers it.
type problem string
