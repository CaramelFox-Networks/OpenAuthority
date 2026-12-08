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

// Replay returns a CA's status from its entries (in log order), and the latest entry that
// restarted probation, if any. Over a re-enrolled CA's history, the predecessor's "superseded" is
// followed by the successor's "reenrolled", which carries the status on. A successor first
// enrolled on its own and then adopted by a re-enrollment: its status events before its
// "reenrolled" entry are replaced by the history it adopted, so they are skipped.
func Replay(entries []Entry) (string, *Entry) {
	status, beforeSuperseded := "none", "none"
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
			status = "probationary"
		case "certificate_promoted":
			if status != "revoked" && status != "expired" {
				status = "active"
			}
		case "constraints_reevaluated":
			if status != "revoked" && status != "expired" {
				status = "probationary"
			}
		case "certificate_revoked":
			status = "revoked"
		case "certificate_expired":
			status = "expired"
		case "certificate_reinstated":
			if m := restoredStatus.FindStringSubmatch(e.Details); status == "revoked" && m != nil {
				status = m[1]
			}
			if strings.HasPrefix(e.Details, reverifiedPrefix) {
				restart = e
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

func hours(h float64) time.Duration { return time.Duration(h * float64(time.Hour)) }

// Eligibility applies the release eligibility rules (docs/TRUST_STORE_RELEASES.md) to a CA's
// entries. An empty fingerprint or notAfter skips that check. It returns why not, if not.
func Eligibility(entries []Entry, fingerprint, notAfter string, asOf time.Time, rules Rules) (bool, string) {
	entries = append([]Entry(nil), entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].TreePosition < entries[j].TreePosition })
	for _, e := range entries {
		if e.LeafHash == "" || e.Nonce == "" {
			return false, "entry without leaf hash"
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
	// The certificate is the one it was added, or last re-enrolled, as
	if fingerprint != "" {
		d, fp := strings.ToLower(identity.Details), strings.ToLower(fingerprint)
		if !strings.Contains(d, "fingerprint: "+fp) && !strings.Contains(d, "fingerprint: "+fp[:min(16, len(fp))]+"...") {
			return false, identity.CheckType + " names another certificate"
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
	// Every target that has passed since the identity entry has passed recently, not just one of them
	type key struct{ kind, target string }
	current, order := map[key]Entry{}, []key{}
	for _, e := range ok {
		if e.TreePosition <= identity.TreePosition {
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
