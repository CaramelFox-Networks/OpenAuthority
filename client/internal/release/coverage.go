// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// GeneralName tags (RFC 5280 §4.2.1.6) that name constraints use here.
const (
	nameEmail = 1
	nameDNS   = 2
	nameURI   = 6
	nameIP    = 7
)

var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// generalName is the base of one GeneralSubtree: its tag, and its content as encoded.
type generalName struct {
	tag   int
	value []byte
}

// parseNameConstraints reads a Name Constraints extension's value. Unlike crypto/x509 it keeps every
// name type, and it fails on anything it doesn't understand: a constraint must never be passed over.
func parseNameConstraints(value []byte) (permitted, excluded []generalName, err error) {
	root, err := readTLV(value, 0)
	if err != nil || root.tag != 0x30 || root.end != len(value) {
		return nil, nil, errDER
	}
	lists, err := children(value, root)
	if err != nil {
		return nil, nil, err
	}
	seen := map[int][]generalName{}
	for _, trees := range lists {
		if (trees.tag != 0xa0 && trees.tag != 0xa1) || seen[trees.tag] != nil {
			return nil, nil, errDER
		}
		subtrees, err := children(value, trees)
		if err != nil || len(subtrees) == 0 {
			return nil, nil, errDER
		}
		for _, s := range subtrees {
			parts, err := children(value, s)
			if err != nil || s.tag != 0x30 || len(parts) == 0 || !isGeneralName(parts[0].tag) {
				return nil, nil, errDER
			}
			for _, p := range parts[1:] { // RFC 5280 §4.2.1.10: minimum is 0 and maximum absent
				if !bytes.Equal(value[p.start:p.end], []byte{0x80, 1, 0}) {
					return nil, nil, errDER
				}
			}
			name := generalName{parts[0].tag & 0x1f, value[parts[0].body:parts[0].end]}
			if !name.wellFormed() {
				return nil, nil, errDER
			}
			seen[trees.tag] = append(seen[trees.tag], name)
		}
	}
	return seen[0xa0], seen[0xa1], nil
}

// isGeneralName says whether a tag is a GeneralName's: context-specific, in one byte, and primitive for
// the types read here.
func isGeneralName(tag int) bool {
	n := tag & 0x1f
	return tag&0xc0 == 0x80 && (tag&0x20 == 0 || (n != nameEmail && n != nameDNS && n != nameURI && n != nameIP))
}

// The forms of name every parser reads the same way: "example.com" or ".example.com", without a dot at
// the end, and "user@example.com" without quotes. A URI constraint is a host, never an IP address.
var (
	labels         = `[!-\-/-?A-~]+(\.[!-\-/-?A-~]+)*`
	atom           = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
	constraintName = regexp.MustCompile(`^(\.?` + labels + `)?$`)
	mailbox        = regexp.MustCompile(`^` + atom + `(\.` + atom + `)*@` + labels + `$`)
	addressLike    = regexp.MustCompile(`:|^[0-9.]+$`)
)

func (n generalName) wellFormed() bool {
	switch s := string(n.value); n.tag {
	case nameIP:
		_, ok := constraintPrefix(n.value)
		return ok
	case nameEmail:
		return constraintName.MatchString(s) || mailbox.MatchString(s)
	case nameDNS:
		return constraintName.MatchString(s)
	case nameURI:
		return constraintName.MatchString(s) && !addressLike.MatchString(s)
	}
	return true
}

// constraintPrefix is the range of an iPAddress constraint: an address and a mask, which must have no holes.
func constraintPrefix(b []byte) (netip.Prefix, bool) {
	if len(b) != 8 && len(b) != 32 {
		return netip.Prefix{}, false
	}
	half := len(b) / 2
	addr, _ := netip.AddrFromSlice(b[:half])
	ones, bits := net.IPMask(b[half:]).Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones).Masked(), true
}

// checkedDomain is the domain whose TXT record is checked for a dNSName constraint: it speaks for
// everything below it.
func checkedDomain(constraint string) string {
	d := strings.TrimPrefix(strings.TrimPrefix(constraint, "*"), ".")
	return strings.TrimSuffix(strings.ToLower(strings.Trim(d, " ")), ".")
}

// emailCovered says whether every mailbox an rfc822Name constraint permits is within one of the
// dNSName constraints.
func emailCovered(email string, domains []string) bool {
	host := strings.TrimSuffix(strings.ToLower(email), ".")
	at := strings.LastIndex(host, "@")
	host = host[at+1:]
	below := at < 0 && strings.HasPrefix(host, ".") // ".host": mailboxes at subdomains of host only
	if below {
		host = host[1:]
	}
	if host == "" {
		return false
	}
	for _, d := range domains {
		d = strings.TrimRight(strings.ToLower(d), ".")
		base := strings.TrimPrefix(d, ".")
		if strings.HasSuffix(host, "."+base) || (host == base && (below || base == d)) {
			return true
		}
	}
	return false
}

// identityEntry is the entry that names the CA's present certificate (its last certificate_added or
// certificate_reenrolled), or nil if there is none.
func identityEntry(entries []Entry) *Entry {
	var out *Entry
	for i, e := range entries {
		if (e.CheckType == "certificate_added" || e.CheckType == "certificate_reenrolled") &&
			(out == nil || e.TreePosition > out.TreePosition) {
			out = &entries[i]
		}
	}
	return out
}

// namedCA is the id of the CA whose certificate the identity entry names, or -1.
func namedCA(entries []Entry) int64 {
	if e := identityEntry(entries); e != nil {
		return ca(*e)
	}
	return -1
}

const constraintsUnreadable = "its Name Constraints can't be read"

// CoverageProblem is rule 8 (docs/PROTOCOL.md §9.2): why the certificate may issue for a DNS name or
// IP range that has not passed a check since the entry that named the certificate, or "". That each
// check is recent enough is rule 5's business.
func CoverageProblem(der []byte, entries []Entry) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return constraintsUnreadable
	}
	var permitted, excluded []generalName
	found, critical := false, false
	for _, ext := range cert.Extensions { // (crypto/x509 refuses a certificate with the same extension twice)
		if ext.Id.Equal(oidNameConstraints) {
			found, critical = true, ext.Critical
			if permitted, excluded, err = parseNameConstraints(ext.Value); err != nil {
				return constraintsUnreadable
			}
		}
	}
	if !found {
		return "it has no Name Constraints"
	}
	var domains, emails []string
	var ranges []netip.Prefix
	otherType := false
	for _, n := range permitted {
		switch n.tag {
		case nameDNS:
			domains = append(domains, string(n.value))
		case nameEmail:
			emails = append(emails, string(n.value))
		case nameIP:
			p, _ := constraintPrefix(n.value) // (well formed, or parseNameConstraints would have failed)
			ranges = append(ranges, p)
		default:
			otherType = true
		}
	}
	noDNS := false // every DNS name is excluded
	for _, n := range excluded {
		noDNS = noDNS || (n.tag == nameDNS && len(n.value) == 0)
	}
	switch {
	case !critical:
		return "its Name Constraints are not critical"
	case otherType:
		return "it permits names of a type that can't be checked"
	case len(domains) == 0 && len(ranges) == 0:
		return "it permits no DNS names or IP ranges"
	case len(domains) == 0 && !noDNS:
		return "it permits every DNS name"
	}
	for _, d := range domains {
		if checkedDomain(d) == "" {
			return "it permits every DNS name"
		}
	}
	for _, e := range emails {
		if !emailCovered(e, domains) {
			return "permitted email " + e + " is not within a permitted DNS name"
		}
	}

	identity := identityEntry(entries)
	checkedDomains, checkedRanges := map[string]bool{}, map[netip.Prefix]bool{}
	for _, e := range entries {
		// (a check under the id of a CA this one replaced looked for the replaced certificate)
		if !bool(e.Success) || (identity != nil && (e.TreePosition <= identity.TreePosition || ca(e) != ca(*identity))) {
			continue
		}
		switch e.CheckType {
		case "dns":
			checkedDomains[e.Target] = true
		case "whois":
			if p, err := netip.ParsePrefix(e.Target); err == nil {
				checkedRanges[p.Masked()] = true
			}
		}
	}
	for _, d := range domains {
		if !checkedDomains[checkedDomain(d)] {
			return "permitted DNS name " + d + " has not passed a check"
		}
	}
	for _, r := range ranges {
		if !checkedRanges[r] {
			return "permitted IP range " + r.String() + " has not passed a check"
		}
	}
	return ""
}
