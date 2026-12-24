// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package dnssec

import (
	"encoding/base64"
	"net/url"
	"strings"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/jcs"
)

// Evidence is a DNS check's evidence document (docs/VERIFICATION_EVIDENCE.md), as far as it
// matters here.
type Evidence struct {
	Type           string `json:"type"`
	Domain         string `json:"domain"`
	ExpectedRecord string `json:"expected_record"`
	CapturedAt     string `json:"captured_at"`
	Responses      []struct {
		OK       bool   `json:"ok"`
		URL      string `json:"url"`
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

// weakLinksSince is when every new evidence document had come to record weak links.
var weakLinksSince = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

// Legacy is evidence from before weak links were recorded, which counted a weak zone as proven. Newer
// evidence that leaves them out gets no such benefit.
func (e *Evidence) Legacy() bool {
	at, err := time.Parse(time.RFC3339Nano, e.CapturedAt)
	return err == nil && at.Before(weakLinksSince) && (e.DNSSEC == nil || e.DNSSEC.WeakLinks == nil)
}

// ParseEvidence reads an evidence document.
func ParseEvidence(raw []byte) (*Evidence, error) {
	v, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	var e Evidence
	if err := jcs.Into(v, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// independentHosts are the resolvers whose answers count, by the host in their URL. The operator's own is only
// a witness.
var independentHosts = map[string]bool{"cloudflare-dns.com": true, "dns.google": true, "dns.quad9.net": true}

// serviceSignedZoneOf is signedZoneOf by what the service can check of a chain.
func serviceSignedZoneOf(name string, chain [][]byte, at time.Time, anchors []Anchor) string {
	v, err := NewValidator(chain, at.Unix(), anchors)
	if err != nil {
		return ""
	}
	v.service = true
	return v.signedZoneOf(name)
}

// Assess validates a successful DNS check's evidence (as src/verification/dnssec-check.ts). The
// status is "proven", "weak" (a zone below the TLD uses a weak algorithm; weak links at the TLD or
// root leave it proven), "unsigned", "unsupported" (signed only with an algorithm the service can't
// check, below no zone that is proven signed: no better than unsigned), "no-chain" or "invalid"; the
// links are the validated chain's weak links. It is decided, as the service does, from the independent
// resolvers' answers for the name that the check passed at: the first of _openauthority.<domain> and <domain>
// for which two of them returned the record.
func Assess(e *Evidence, anchors []Anchor) (status, detail string, links []WeakLink) {
	domain := strings.ToLower(e.Domain)
	want := lowerASCII(noSpace(e.ExpectedRecord))
	type answer struct {
		query string
		raw   []byte
	}
	var answers, signed []answer
	agree := map[string]map[string]bool{"_openauthority." + domain: {}, domain: {}}
	for _, r := range e.Responses {
		u, err := url.Parse(r.URL)
		if !r.OK || err != nil || !independentHosts[strings.ToLower(u.Hostname())] {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(r.Response)
		// The record is looked for at these two names. Signed or not, an answer about another is no evidence
		q := strings.TrimSuffix(strings.ToLower(r.Query), ".")
		if err != nil || agree[q] == nil {
			continue
		}
		answers = append(answers, answer{q, raw})
		if answersWith(raw, q, want) {
			agree[q][strings.ToLower(u.Hostname())] = true
		}
	}
	name := "_openauthority." + domain
	agreed := len(agree[name]) >= 2
	if !agreed && len(agree[domain]) >= 2 {
		name, agreed = domain, true
	}
	for _, a := range answers {
		rrs, err := Records(a.raw)
		if err != nil || (agreed && a.query != name) {
			continue
		}
		hasRecord, hasSig := false, false
		for _, rr := range rrs {
			hasRecord = hasRecord || (rr.Type == TypeTXT && rr.Name == a.query && TXTText(rr.RData) == want)
			hasSig = hasSig || (rr.Type == TypeRRSIG && rr.Name == a.query)
		}
		if hasRecord && hasSig {
			signed = append(signed, a)
		}
	}
	if len(signed) > 0 && len(e.DNSSECChain) == 0 {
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
	if len(signed) == 0 {
		// Unsigned, unless the evidence itself proves that a zone holding the name is signed
		if zone := serviceSignedZoneOf(name, chain, at, anchors); err == nil && zone != "" {
			return "invalid", zone + " is DNSSEC-signed, but no answer carried signatures", nil
		}
		return "unsigned", "", nil
	}
	if err != nil {
		return "invalid", "evidence time or chain is unreadable", nil
	}
	var reasons []string
	checkable := false
	for _, s := range signed {
		v, err := NewValidator(append([][]byte{s.raw}, chain...), at.Unix(), anchors)
		var zone string
		if err == nil {
			// Only the TXT record itself counts, not other TXT records in the RRset
			zone, err = v.Validate(s.query, TypeTXT)
		}
		if err != nil {
			checkable = checkable || v == nil || v.hasSupportedSignature(s.query, TypeTXT)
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
	if !checkable && serviceSignedZoneOf(signed[0].query, chain, at, anchors) == "" {
		return "unsupported", "signed only with algorithms the service can't check, and no zone of its name is proven signed", nil
	}
	return "invalid", reasons[0], nil
}
