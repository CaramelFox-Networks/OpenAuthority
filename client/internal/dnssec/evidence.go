// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package dnssec

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// Evidence is a DNS check's evidence document (docs/VERIFICATION_EVIDENCE.md), as far as it
// matters here.
type Evidence struct {
	ExpectedRecord string `json:"expected_record"`
	CapturedAt     string `json:"captured_at"`
	Responses      []struct {
		OK       bool   `json:"ok"`
		Query    string `json:"query"`
		Response string `json:"response"`
	} `json:"responses"`
	DNSSECChain []struct {
		Response string `json:"response"`
	} `json:"dnssec_chain"`
	DNSSEC *struct {
		WeakLinks *[]WeakLink `json:"weak_links"`
	} `json:"dnssec"`
}

// Legacy is evidence from before weak links were recorded, which counted a weak zone as proven.
func (e *Evidence) Legacy() bool { return e.DNSSEC == nil || e.DNSSEC.WeakLinks == nil }

// ParseEvidence reads an evidence document.
func ParseEvidence(raw []byte) (*Evidence, error) {
	var e Evidence
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// Assess validates a successful DNS check's evidence (as src/verification/dnssec-check.ts). The
// status is "proven", "weak" (a zone below the TLD uses a weak algorithm; weak links at the TLD or
// root leave it proven), "unsigned", "no-chain" or "invalid"; the links are the validated chain's
// weak links.
func Assess(e *Evidence, anchors []Anchor) (status, detail string, links []WeakLink) {
	want := strings.ToLower(strings.Join(strings.Fields(e.ExpectedRecord), ""))
	type answer struct {
		query string
		raw   []byte
	}
	var signed []answer
	for _, r := range e.Responses {
		if !r.OK || r.Response == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(r.Response)
		if err != nil {
			continue
		}
		rrs, err := Records(raw)
		if err != nil {
			continue
		}
		q := strings.TrimSuffix(strings.ToLower(r.Query), ".")
		hasRecord, hasSig := false, false
		for _, rr := range rrs {
			hasRecord = hasRecord || (rr.Type == TypeTXT && rr.Name == q && TXTText(rr.RData) == want)
			hasSig = hasSig || (rr.Type == TypeRRSIG && rr.Name == q)
		}
		if hasRecord && hasSig {
			signed = append(signed, answer{q, raw})
		}
	}
	if len(signed) == 0 {
		return "unsigned", "", nil
	}
	if len(e.DNSSECChain) == 0 {
		return "no-chain", "signed answer, but no DNSKEY/DS chain was recorded", nil
	}
	at, err := time.Parse(time.RFC3339Nano, e.CapturedAt)
	var chain [][]byte
	for _, c := range e.DNSSECChain {
		if c.Response == "" || err != nil {
			continue
		}
		var m []byte
		if m, err = base64.StdEncoding.DecodeString(c.Response); err == nil {
			chain = append(chain, m)
		}
	}
	if err != nil {
		return "invalid", "evidence time or chain is unreadable", nil
	}
	var reasons []string
	for _, s := range signed {
		v, err := NewValidator(append([][]byte{s.raw}, chain...), at.Unix(), anchors)
		var zone string
		if err == nil {
			// Only the TXT record itself counts, not other TXT records in the RRset
			zone, err = v.Validate(s.query, TypeTXT)
		}
		if err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		links := v.WeakLinks(zone)
		var own []WeakLink
		for _, w := range links {
			if IsOwnZone(w.Zone) {
				own = append(own, w)
			}
		}
		if len(own) > 0 {
			return "weak", s.query + " signed by " + dot(zone) + ", with weak algorithms in its own zones: " + WeakText(own), links
		}
		return "proven", s.query + " signed by " + dot(zone), links
	}
	return "invalid", reasons[0], nil
}
