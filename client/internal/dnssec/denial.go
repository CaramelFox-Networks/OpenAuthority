// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package dnssec

import (
	"crypto/sha1"
	"encoding/base32"
	"strings"
)

// Denial of existence: how a signed zone proves that it delegates a name without DNSSEC (RFC 4035 §5.2, RFC
// 5155 §8.9), so that unsigned answers for the name are right.

// nsec3MaxIterations: NSEC3 records with more hash iterations prove nothing here (RFC 9276 §3.2 has them at 0).
const nsec3MaxIterations = 100

// recordLabel is the label a CA's record stands at, below the domain that the check is for.
const recordLabel = "_openauthority"

var dsDigests = map[byte]bool{1: true, 2: true, 4: true}

// denial is the one NSEC or NSEC3 record of a name in one message, with its signatures. They are kept apart by
// message because a zone can have changed its chain of them between two answers.
type denial struct {
	setKey
	*rrset
}

type typeSet map[int]bool

// bitmapTypes reads an NSEC or NSEC3 type bitmap (RFC 4034 §4.1.2).
func bitmapTypes(data []byte) (typeSet, bool) {
	types, last := typeSet{}, -1
	for len(data) > 0 {
		if len(data) < 2 || int(data[0]) <= last || data[1] < 1 || data[1] > 32 || len(data) < 2+int(data[1]) {
			return nil, false
		}
		last = int(data[0])
		for i, octet := range data[2 : 2+int(data[1])] {
			for bit := range 8 {
				if octet&(0x80>>bit) != 0 {
					types[last*256+i*8+bit] = true
				}
			}
		}
		data = data[2+int(data[1]):]
	}
	return types, true
}

// nsecTypes are the types at an NSEC record's owner. The next owner's name, before them, is never compressed.
func nsecTypes(rdata []byte) (typeSet, bool) {
	for len(rdata) > 0 && rdata[0] > 0 && rdata[0] < 64 {
		rdata = rdata[min(1+int(rdata[0]), len(rdata)):]
	}
	if len(rdata) == 0 || rdata[0] != 0 {
		return nil, false
	}
	return bitmapTypes(rdata[1:])
}

type nsec3 struct {
	owner, next string // hashes, as a record's first label has them
	optOut      bool
	iterations  int
	salt        string
	types       typeSet
	set         *rrset
}

// Base 32 with the extended hex alphabet, in lower case: it sorts as the octets do.
var base32hex = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

// parseNSEC3 reads an NSEC3 record that a validator has to know: SHA-1, and no flag but opt-out (RFC 5155 §8.1,
// §8.2).
func parseNSEC3(owner string, set *rrset) (nsec3, bool) {
	d := set.rdatas[0]
	if len(d) < 5 || d[0] != 1 || d[1] > 1 {
		return nsec3{}, false
	}
	end := 5 + int(d[4])
	if raw, err := base32hex.DecodeString(owner); err != nil || len(raw) != sha1.Size || base32hex.EncodeToString(raw) != owner ||
		len(d) < end+1+sha1.Size || d[end] != sha1.Size {
		return nsec3{}, false
	}
	types, ok := bitmapTypes(d[end+1+sha1.Size:])
	return nsec3{owner, base32hex.EncodeToString(d[end+1 : end+1+sha1.Size]), d[1] == 1, be16(d[2:]), string(d[5:end]), types, set}, ok
}

// hash is a name's hash with this record's parameters (RFC 5155 §5).
func (r *nsec3) hash(name string) string {
	digest := NameWire(name)
	for range r.iterations + 1 {
		h := sha1.Sum(append(digest, r.salt...)) // #nosec G401 -- the only hash NSEC3 has
		digest = h[:]
	}
	return base32hex.EncodeToString(digest)
}

// covers is whether a hash lies between the record's own and the next, which for the last record is the first one's.
func (r *nsec3) covers(h string) bool {
	if r.owner < r.next {
		return r.owner < h && h < r.next
	}
	return h > r.owner || h < r.next
}

// nsec3Records are a zone's NSEC3 records, not yet verified. They must share their salt and iterations, or none
// count.
func (v *Validator) nsec3Records(zone string) []nsec3 {
	var out []nsec3
	for _, d := range v.denials {
		label, parent, _ := strings.Cut(d.name, ".")
		if d.rtype != typeNSEC3 || parent != zone {
			continue
		}
		if r, ok := parseNSEC3(label, d.rrset); ok {
			out = append(out, r)
		}
	}
	for _, r := range out {
		if r.salt != out[0].salt || r.iterations != out[0].iterations || r.iterations > nsec3MaxIterations {
			return nil
		}
	}
	return out
}

// signedBy is whether zone signed an RRset under its own name, not as the expansion of a wildcard.
func (v *Validator) signedBy(zone string, keys [][]byte, set *rrset, name string, rtype int) bool {
	exact := &rrset{class: set.class, rdatas: set.rdatas}
	for _, s := range set.sigs {
		if s.labels == len(labels(name)) {
			exact.sigs = append(exact.sigs, s)
		}
	}
	_, err := v.verifySet(exact, name, rtype, keys, &zone, 0)
	return err == nil
}

// delegatesUnsigned is whether zone, which is proven signed, proves that the name below it is not in it, nor in a
// signed zone that it delegates: a name on the way down is delegated without a DS record, or with none that can be
// used. The labels in below are those of the name that the zone's own name lacks.
func (v *Validator) delegatesUnsigned(zone string, keys [][]byte, below []string) bool {
	if len(keys) == 0 {
		return false
	}
	records := v.nsec3Records(zone)
	// typesAt gives the types that a name has by each verified NSEC or NSEC3 record of the zone that is about it
	typesAt := func(name string) (out []typeSet) {
		for _, d := range v.denials {
			if d.rtype == typeNSEC && d.name == name && v.signedBy(zone, keys, d.rrset, name, typeNSEC) {
				if types, ok := nsecTypes(d.rdatas[0]); ok {
					out = append(out, types)
				}
			}
		}
		if len(records) > 0 {
			h := records[0].hash(name)
			for _, r := range records {
				if r.owner == h && v.signedBy(zone, keys, r.set, h+"."+zone, typeNSEC3) {
					out = append(out, r.types)
				}
			}
		}
		return out
	}
	above := zone
	for i := len(below) - 1; i >= 0; i-- {
		name := strings.Join(below[i:], ".") + "." + zone
		if ds := v.rrset(name, TypeDS); len(ds.rdatas) > 0 && v.signedBy(zone, keys, ds, name, TypeDS) {
			for _, d := range ds.rdatas {
				if len(d) > 4 && (supported[int(d[2])] || (!v.service && d[2] == 16)) && dsDigests[d[3]] {
					return false
				}
			}
			return true
		}
		for _, t := range typesAt(name) {
			if t[typeNS] && !t[TypeDS] && !t[typeSOA] {
				return true
			}
		}
		// Opt-out: the zone leaves unsigned delegations out of its NSEC3 records, so one can be where they have
		// nothing. That is no proof for the record's own label: whoever can forge an answer could always claim it.
		if len(records) > 0 && below[i] != recordLabel {
			exists := false // the name above, in this zone itself
			for _, t := range typesAt(above) {
				exists = exists || ((!t[typeNS] || t[typeSOA]) && !t[typeDNAME])
			}
			h := records[0].hash(name)
			for _, r := range records {
				if exists && r.optOut && r.covers(h) && v.signedBy(zone, keys, r.set, r.owner+"."+zone, typeNSEC3) {
					return true
				}
			}
		}
		above = name
	}
	return false
}
