// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"regexp"
	"sort"

	"github.com/caramelfox-networks/openauthority/client/internal/dnssec"
)

// EvidenceRef is how a check's details name its evidence document.
var EvidenceRef = regexp.MustCompile(`\[evidence sha256:([0-9a-f]{64})\]`)

// FetchEvidence returns an evidence document by its SHA-256.
type FetchEvidence func(sha256hex string) ([]byte, error)

// DNSSECProblems validates each CA's DNSSEC claim against the evidence of its DNS checks,
// fetched and checked by hash: every domain it claims proven (or weak) must be, by the chain its
// evidence recorded, validated here from the root trust anchor.
func DNSSECProblems(certs []Certificate, fetch FetchEvidence, anchors []dnssec.Anchor) []string {
	var problems []string
	for _, c := range certs {
		evidence := map[string][]byte{}
		for _, e := range c.Entries {
			if m := EvidenceRef.FindStringSubmatch(e.Details); e.CheckType == "dns" && m != nil {
				if _, done := evidence[m[1]]; !done {
					if raw, err := fetch(m[1]); err == nil { // missing evidence is reported by the claim check
						evidence[m[1]] = raw
					}
				}
			}
		}
		if why := dnssecClaimProblem(c, evidence, anchors); why != "" {
			problems = append(problems, fmt.Sprintf("CA %d: its DNSSEC status %s", c.CAID, why))
		}
	}
	return problems
}

func dnssecClaimProblem(c Certificate, evidence map[string][]byte, anchors []dnssec.Anchor) string {
	claim := c.DNSSEC
	entries := append([]Entry(nil), c.Entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].TreePosition < entries[j].TreePosition })
	latest := map[string]Entry{}
	for _, e := range entries {
		if e.CheckType == "dns" && bool(e.Success) {
			latest[e.Target] = e
		}
	}
	var claimed, checked []string
	for _, d := range claim.Domains {
		claimed = append(claimed, d.Domain)
	}
	for d := range latest {
		checked = append(checked, d)
	}
	sort.Strings(claimed)
	sort.Strings(checked)
	if !reflect.DeepEqual(claimed, checked) {
		return "does not list exactly the domains checked"
	}
	proven := 0
	for _, d := range claim.Domains {
		if d.Status == "proven" {
			proven++
		}
	}
	overall := "none"
	if len(claim.Domains) > 0 && proven == len(claim.Domains) {
		overall = "proven"
	} else if proven > 0 {
		overall = "partial"
	}
	if claim.Status != overall {
		return fmt.Sprintf("says %s where its domains make it %s", claim.Status, overall)
	}
	for _, d := range claim.Domains {
		if d.Status != "proven" && d.Status != "weak" {
			if len(d.WeakLinks) > 0 {
				return fmt.Sprintf("%s: lists weak links for a %s domain", d.Domain, d.Status)
			}
			continue
		}
		ref := EvidenceRef.FindStringSubmatch(latest[d.Domain].Details)
		var raw []byte
		if ref != nil {
			raw = evidence[ref[1]]
		}
		if h := sha256.Sum256(raw); raw == nil || hex.EncodeToString(h[:]) != ref[1] {
			return fmt.Sprintf("%s: claimed %s, but its evidence is not retrievable", d.Domain, d.Status)
		}
		doc, err := dnssec.ParseEvidence(raw)
		if err != nil {
			return fmt.Sprintf("%s: claimed %s, but its evidence can't be read", d.Domain, d.Status)
		}
		status, detail, links := dnssec.Assess(doc, anchors)
		// Evidence from before weak links were recorded counted a weak zone as proven
		legacy := doc.Legacy()
		if legacy && status == "weak" {
			status = "proven"
		}
		if status != d.Status {
			why := fmt.Sprintf("%s: claimed %s, but its evidence is %s", d.Domain, d.Status, status)
			if detail != "" {
				why += " " + detail
			}
			return why
		}
		want := []WeakLink{}
		if !legacy {
			for _, l := range links {
				want = append(want, WeakLink{l.Zone, l.Problem})
			}
		}
		have := d.WeakLinks
		if have == nil {
			have = []WeakLink{}
		}
		if !reflect.DeepEqual(have, want) {
			return fmt.Sprintf("%s: its weak links are not the ones its evidence's chain shows", d.Domain)
		}
	}
	return ""
}
