// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reenrolledFrom = regexp.MustCompile(`^Re-enrolled from CA (\d+) \(fingerprint sha256 ([0-9a-f]{64})\)`)
	restoredStatus = regexp.MustCompile(`Restored status: (active|probationary)`)
)

// reverifiedPrefix starts the details of a reinstatement of a CA revoked for failed checks that
// passed them all again on re-upload. It restarts probation, as does a re-enrollment of a CA
// that was still probationary.
const reverifiedPrefix = "Certificate reinstated after a new round of verification"

// policyRevocationPrefix starts the details of a revocation by the policy re-evaluation, the only kind
// that a reinstatement without new checks undoes.
const policyRevocationPrefix = "Certificate revoked on name constraint re-evaluation: "

// Replay returns a CA's status from its entries (in log order), and the latest entry that
// restarted probation, if any. Over a re-enrolled CA's history, the predecessor's "superseded" is
// followed by the successor's "reenrolled", which carries the status on. A successor first
// enrolled on its own and then adopted by a re-enrollment: its status events before its
// "reenrolled" entry are replaced by the history it adopted, so they are skipped.
//
// Nothing but a successor's "reenrolled" leaves "superseded". A revocation is undone by a
// re-verification, which restarts probation, or, if the policy re-evaluation made it, by a
// reinstatement to at most the status it took away.
func Replay(entries []Entry) (string, *Entry) {
	status, beforeSuperseded, beforeRevoked := "none", "none", "none"
	byPolicy := false // whether nothing but the policy re-evaluation revoked it since
	var restart *Entry
	reenrolledAt := map[int64]uint64{}
	for _, e := range entries {
		if e.CheckType == "certificate_reenrolled" && e.CAID != nil {
			reenrolledAt[*e.CAID] = e.TreePosition
		}
	}
	for i := range entries {
		e := &entries[i]
		if at, ok := reenrolledAt[ca(*e)]; ok && e.CAID != nil && e.TreePosition < at {
			continue
		}
		switch e.CheckType {
		case "certificate_superseded":
			if status == "active" || status == "probationary" {
				beforeSuperseded, status = status, "superseded"
			}
		case "certificate_reenrolled":
			if status == "superseded" {
				status = beforeSuperseded
				if status == "probationary" {
					restart = e
				}
			}
		case "certificate_added":
			if status != "superseded" {
				status = "probationary"
			}
		case "certificate_promoted":
			if status == "probationary" {
				status = "active"
			}
		case "constraints_reevaluated":
			if status == "active" {
				status = "probationary"
			}
		case "certificate_revoked", "certificate_expired":
			ended := strings.TrimPrefix(e.CheckType, "certificate_")
			if status == "superseded" {
				beforeSuperseded, byPolicy = ended, false
				break
			}
			if status == "active" || status == "probationary" {
				beforeRevoked, byPolicy = status, true
			}
			byPolicy = byPolicy && strings.HasPrefix(e.Details, policyRevocationPrefix)
			status = ended
		case "certificate_reinstated":
			m := restoredStatus.FindStringSubmatch(e.Details)
			switch {
			case status != "revoked" || m == nil:
			case strings.HasPrefix(e.Details, reverifiedPrefix):
				status, restart = "probationary", e
			case byPolicy && m[1] == "active" && beforeRevoked == "active":
				status = "active"
			case byPolicy:
				status = "probationary"
			}
		}
	}
	return status, restart
}

// HistoryCAIDs returns the CA ids whose entries may appear in a release certificate's evidence:
// its own, and those of the CAs it was re-enrolled from.
func HistoryCAIDs(caID int64, entries []Entry) map[int64]bool {
	ids := map[int64]bool{caID: true}
	sorted := append([]Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].TreePosition > sorted[j].TreePosition })
	for _, e := range sorted {
		if e.CheckType != "certificate_reenrolled" || e.CAID == nil || !ids[*e.CAID] {
			continue
		}
		if m := reenrolledFrom.FindStringSubmatch(e.Details); m != nil {
			if id, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				ids[id] = true
			}
		}
	}
	return ids
}

// statusEvents are the entries that a CA's status is replayed from.
var statusEvents = map[string]bool{"certificate_added": true, "certificate_promoted": true, "constraints_reevaluated": true,
	"certificate_revoked": true, "certificate_expired": true, "certificate_reinstated": true, "certificate_superseded": true,
	"certificate_reenrolled": true}

// PublishedRules are the parameters every release uses (docs/PROTOCOL.md §9.2). A release states them
// too, but they are not taken from it: weaker ones would let in a CA these rules keep out.
var PublishedRules = Rules{MinSuccessfulVerifications: 28, ProbationaryPeriodDays: 7, VerificationStalenessHours: 48}

// clockSkew is how far the service's clocks may disagree: an entry is written before the checkpoint that
// covers it, and says so.
const clockSkew = 5 * time.Minute

func hours(h float64) time.Duration { return time.Duration(h * float64(time.Hour)) }

// namedFingerprint is the certificate that an identity entry names: the one at the end of its details. The CA
// chose the subject before it, which could name another.
var namedFingerprint = regexp.MustCompile(`Fingerprint: (?:([0-9a-f]{64})|([0-9a-f]{16})\.\.\.)(?:\. It was still probationary, so probation starts over)?$`)

// fullFingerprintsSince is when entries began to name the whole fingerprint, not just its first 16 digits.
var fullFingerprintsSince = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// namesFingerprint is whether an identity entry names a certificate, by its SHA-256 fingerprint.
func namesFingerprint(e Entry, fingerprint string) bool {
	m, fp := namedFingerprint.FindStringSubmatch(e.Details), strings.ToLower(fingerprint)
	if m == nil {
		return false
	}
	return m[1] == fp || (m[2] != "" && strings.HasPrefix(fp, m[2]) && mustTime(e.CheckedAt).Before(fullFingerprintsSince))
}

// Eligibility applies the release eligibility rules (docs/TRUST_STORE_RELEASES.md) to a CA's
// entries. An empty fingerprint or notAfter skips that check. It returns why not, if not.
func Eligibility(entries []Entry, fingerprint, notAfter string, asOf time.Time, rules Rules) (bool, string) {
	entries = append([]Entry(nil), entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].TreePosition < entries[j].TreePosition })
	for _, e := range entries {
		if e.LeafHash == "" || e.Nonce == "" {
			return false, "entry without leaf hash"
		}
		if _, err := ParseTime(e.CheckedAt); err != nil {
			return false, "entry without a readable time"
		}
	}
	var added, identity *Entry
	for i := range entries {
		switch entries[i].CheckType {
		case "certificate_added":
			if added == nil {
				added = &entries[i]
			}
			identity = &entries[i]
		case "certificate_reenrolled":
			identity = &entries[i]
		}
	}
	if added == nil {
		return false, "no certificate_added"
	}
	// A second enrollment under the same id would inherit the first one's probation and checks
	enrolled := map[int64]bool{}
	for _, e := range entries {
		if e.CheckType == "certificate_added" {
			if enrolled[ca(e)] {
				return false, "a CA id was added twice"
			}
			enrolled[ca(e)] = true
		}
	}
	// The certificate is the one it was added, or last re-enrolled, as
	if fingerprint != "" {
		if !namesFingerprint(*identity, fingerprint) {
			return false, identity.CheckType + " names another certificate"
		}
	}
	// Each re-enrollment was from the certificate its predecessor had, and the only one: otherwise it would
	// hand that CA's history to a certificate the log never tied to it, or once more, without what happened
	// to its first successor
	named := map[int64]Entry{}
	for _, e := range entries {
		if e.CheckType != "certificate_added" && e.CheckType != "certificate_reenrolled" {
			continue
		}
		if e.CheckType == "certificate_reenrolled" {
			m := reenrolledFrom.FindStringSubmatch(e.Details)
			if m == nil {
				return false, "a re-enrollment that doesn't name the CA it replaced"
			}
			id, err := strconv.ParseInt(m[1], 10, 64)
			if had, ok := named[id]; err != nil || !ok || !namesFingerprint(had, m[2]) {
				return false, fmt.Sprintf("re-enrolled from another certificate than CA %s had", m[1])
			}
			superseded, byThis := 0, false
			for _, x := range entries {
				if x.CheckType == "certificate_superseded" && x.CAID != nil && *x.CAID == id {
					superseded++
					byThis = x.TreePosition < e.TreePosition && strings.HasPrefix(x.Details, fmt.Sprintf("Superseded by CA %d ", ca(e)))
				}
			}
			if superseded != 1 || !byThis {
				return false, fmt.Sprintf("the log doesn't show CA %d replaced once, by CA %d", id, ca(e))
			}
		}
		named[ca(e)] = e
	}
	// A re-enrolled CA was re-enrolled once, and all that befell it before is that it was added (adopted). The
	// replay skips what came before, so a second re-enrollment, or one of a revoked CA, would undo it; and a
	// certificate_added after it would start the CA's status over
	for _, e := range entries {
		if e.CheckType != "certificate_reenrolled" {
			continue
		}
		before, again := []string{}, false
		for _, x := range entries {
			if ca(x) != ca(e) || x.TreePosition == e.TreePosition || !statusEvents[x.CheckType] {
				continue
			}
			if x.TreePosition < e.TreePosition {
				before = append(before, x.CheckType)
			}
			again = again || x.CheckType == "certificate_reenrolled" || (x.CheckType == "certificate_added" && x.TreePosition > e.TreePosition)
		}
		if again || len(before) > 1 || (len(before) == 1 && before[0] != "certificate_added") {
			return false, fmt.Sprintf("CA %d was enrolled more than once, or re-enrolled with a history of its own", ca(e))
		}
	}
	status, restart := Replay(entries)
	if status != "active" {
		return false, "log status is " + status
	}
	start := added
	if restart != nil {
		start = restart
	}
	if asOf.Before(mustTime(start.CheckedAt).Add(hours(24 * rules.ProbationaryPeriodDays))) {
		if restart != nil {
			return false, "in probation since its restart"
		}
		return false, "in probation"
	}
	var ok []Entry
	for _, e := range entries {
		if (e.CheckType == "dns" || e.CheckType == "whois") && bool(e.Success) {
			ok = append(ok, e)
		}
	}
	counted := 0
	for _, e := range ok {
		if restart == nil || e.TreePosition > restart.TreePosition {
			counted++
		}
	}
	if counted < rules.MinSuccessfulVerifications {
		if restart != nil {
			return false, fmt.Sprintf("%d successful checks since probation restarted", counted)
		}
		return false, fmt.Sprintf("%d successful checks", counted)
	}
	// Every target that has passed since the identity entry has passed recently, not just one of them. A check
	// under the id of a CA this one replaced looked for the replaced certificate
	type key struct{ kind, target string }
	current, order := map[key]Entry{}, []key{}
	for _, e := range ok {
		if e.TreePosition <= identity.TreePosition || ca(e) != ca(*identity) {
			continue
		}
		k := key{e.CheckType, e.Target}
		if _, seen := current[k]; !seen {
			order = append(order, k)
		}
		current[k] = e
	}
	if len(order) == 0 {
		return false, "no successful check since " + identity.CheckType
	}
	stalest := current[order[0]]
	for _, k := range order[1:] {
		if mustTime(current[k].CheckedAt).Before(mustTime(stalest.CheckedAt)) {
			stalest = current[k]
		}
	}
	if asOf.Sub(mustTime(stalest.CheckedAt)) > hours(rules.VerificationStalenessHours) {
		return false, fmt.Sprintf("last check of %s %s too old", stalest.CheckType, stalest.Target)
	}
	if notAfter != "" && !mustTime(notAfter).After(asOf) {
		return false, "expired"
	}
	return true, ""
}
