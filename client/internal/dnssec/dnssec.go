// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dnssec validates the DNSSEC chain a DNS check's evidence recorded (RFC 4033-4035, RFC
// 6840, RFC 8624): the signed TXT answer, from the IANA root trust anchor down, as of the time the
// check ran, with no trust in any resolver or in the operator. Implemented from the RFCs; it
// shares no code with the service or the monitor, and agrees with them through
// conformance/dnssec.json.
package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
)

// Record types.
const (
	typeNS     = 2
	typeSOA    = 6
	TypeTXT    = 16
	typeDNAME  = 39
	TypeOPT    = 41
	TypeDS     = 43
	TypeRRSIG  = 46
	typeNSEC   = 47
	TypeDNSKEY = 48
	typeNSEC3  = 50

	flagZone   = 0x0100
	flagRevoke = 0x0080
)

// Anchor is a trust anchor, as a DS record.
type Anchor struct {
	KeyTag     int    `json:"keyTag"`
	Algorithm  int    `json:"algorithm"`
	DigestType int    `json:"digestType"`
	Digest     string `json:"digest"`
}

// RootAnchors are the IANA root zone KSKs (KSK-2017 and KSK-2024;
// https://data.iana.org/root-anchors/root-anchors.xml).
var RootAnchors = []Anchor{
	{20326, 8, 2, "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"},
	{38696, 8, 2, "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16"},
}

// Error is why a chain does not validate.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func fail(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

var errMessage = errors.New("malformed DNS message")

// readName reads a (possibly compressed) DNS name and returns it and the offset after it.
func readName(data []byte, off, depth int) (string, int, error) {
	var labels []string
	end := -1
	for {
		if off >= len(data) || depth > 20 {
			return "", 0, errMessage
		}
		n := int(data[off])
		if n == 0 {
			off++
			break
		}
		if n&0xc0 == 0xc0 {
			// A pointer always ends the name (it may follow some labels)
			if off+1 >= len(data) {
				return "", 0, errMessage
			}
			name, _, err := readName(data, (n&0x3f)<<8|int(data[off+1]), depth+1)
			if err != nil {
				return "", 0, err
			}
			labels = append(labels, name)
			end = off + 2
			break
		}
		if n&0xc0 != 0 || off+1+n > len(data) {
			return "", 0, errMessage
		}
		labels = append(labels, string(data[off+1:off+1+n]))
		off += 1 + n
	}
	if end < 0 {
		end = off
	}
	var kept []string
	for _, l := range labels {
		if l != "" {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "."), end, nil
}

// RR is a resource record.
type RR struct {
	Name     string // lower case, no trailing dot; "" is the root
	Type     int
	Class    int
	RData    []byte
	msg      []byte // the whole message, for names inside RDATA
	rdataOff int
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

// Records returns every resource record in a DNS message (answer, authority, additional), but OPT.
func Records(data []byte) ([]RR, error) {
	if len(data) < 12 {
		return nil, errMessage
	}
	off := 12
	for range be16(data[4:]) {
		_, next, err := readName(data, off, 0)
		if err != nil {
			return nil, err
		}
		off = next + 4
	}
	var out []RR
	for range be16(data[6:]) + be16(data[8:]) + be16(data[10:]) {
		name, next, err := readName(data, off, 0)
		if err != nil {
			return nil, err
		}
		off = next
		if off+10 > len(data) {
			return nil, errMessage
		}
		rtype, class, rdlen := be16(data[off:]), be16(data[off+2:]), be16(data[off+8:])
		if off+10+rdlen > len(data) {
			return nil, errMessage
		}
		if rtype != TypeOPT {
			out = append(out, RR{lowerName(name), rtype, class, data[off+10 : off+10+rdlen], data, off + 10})
		}
		off += 10 + rdlen
	}
	return out, nil
}

// noSpace takes out ASCII white space, and no other: the service compares records this way.
func noSpace(s string) string {
	return strings.Map(func(c rune) rune {
		if c == ' ' || (c >= '\t' && c <= '\r') {
			return -1
		}
		return c
	}, s)
}

// lowerASCII puts the letters A to Z in lower case, and no others: strings.ToLower makes an i of U+0130.
func lowerASCII(s string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}, s)
}

// TXTText is a TXT record's strings joined, without white space, in lower case.
func TXTText(rdata []byte) string {
	var b []byte
	for i := 0; i < len(rdata); i += 1 + int(rdata[i]) {
		b = append(b, rdata[i+1:min(i+1+int(rdata[i]), len(rdata))]...)
	}
	return lowerASCII(noSpace(strings.ToValidUTF8(string(b), "�")))
}

// answersWith is whether a DNS message is a response to a question about name with this TXT record, whatever
// name that is at (as when name is an alias).
func answersWith(data []byte, name, record string) bool {
	if len(data) < 12 || data[2]&0x80 == 0 || be16(data[4:]) != 1 {
		return false
	}
	q, off, err := readName(data, 12, 0)
	if err != nil || lowerName(q) != name {
		return false
	}
	off += 4
	found := false
	for range be16(data[6:]) {
		if _, off, err = readName(data, off, 0); err != nil || off+10 > len(data) {
			return false
		}
		rtype, end := be16(data[off:]), off+10+be16(data[off+8:])
		if end > len(data) {
			return false
		}
		found = found || (rtype == TypeTXT && TXTText(data[off+10:end]) == record)
		off = end
	}
	return found
}

// lowerName is a DNS name with the letters A to Z in lower case, and every other octet as it is (RFC 4343).
func lowerName(name string) string {
	b := []byte(name)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// NameWire is a name's canonical (RFC 4034 §6.2) wire form: lower case, uncompressed.
func NameWire(name string) []byte {
	var out []byte
	for _, l := range labels(lowerName(name)) {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func labels(name string) []string {
	var out []string
	for _, l := range strings.Split(name, ".") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func inZone(name, zone string) bool {
	return zone == "" || name == zone || strings.HasSuffix(name, "."+zone)
}

type rrsig struct {
	covered, algorithm, labels int
	originalTTL                uint32
	expiration, inception      uint32
	keyTag                     int
	signer                     string
	signature                  []byte
	signedPrefix               []byte // RDATA up to the signature, signer name in canonical form
}

func parseRRSIG(rr RR) (rrsig, error) {
	d := rr.RData
	if len(d) < 19 {
		return rrsig{}, errMessage
	}
	signer, end, err := readName(rr.msg, rr.rdataOff+18, 0)
	if err != nil {
		return rrsig{}, errMessage
	}
	end = min(end, rr.rdataOff+len(d)) // a name that runs past the record leaves it no signature
	signer = lowerName(signer)
	return rrsig{
		covered: be16(d), algorithm: int(d[2]), labels: int(d[3]), originalTTL: binary.BigEndian.Uint32(d[4:]),
		expiration: binary.BigEndian.Uint32(d[8:]), inception: binary.BigEndian.Uint32(d[12:]), keyTag: be16(d[16:]),
		signer: signer, signature: rr.msg[end : rr.rdataOff+len(d)],
		signedPrefix: append(append([]byte(nil), d[:18]...), NameWire(signer)...),
	}, nil
}

// KeyTag is a DNSKEY's key tag (RFC 4034 Appendix B).
func KeyTag(rdata []byte) int {
	acc := 0
	for i, b := range rdata {
		if i%2 == 0 {
			acc += int(b) << 8
		} else {
			acc += int(b)
		}
	}
	return (acc + acc>>16) & 0xffff
}

// DSDigest is the digest a DS record of this type holds for a DNSKEY, or "" for an unknown type.
func DSDigest(owner string, rdata []byte, digestType int) string {
	data := append(NameWire(owner), rdata...)
	switch digestType {
	case 1:
		h := sha1.Sum(data) // #nosec G401 -- DS digest type 1 is SHA-1 (reported as a weak link)
		return hex.EncodeToString(h[:])
	case 2:
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:])
	case 4:
		h := sha512.Sum384(data)
		return hex.EncodeToString(h[:])
	}
	return ""
}

// serialLE is a <= b in RFC 1982 serial arithmetic (32 bit), as RRSIG times are.
func serialLE(a, b uint32) bool { return b-a < 1<<31 }

// verifyRSA checks an RSASSA-PKCS1-v1_5 signature (RFC 8017 §8.2.2). crypto/rsa refuses keys under 1024 bits, which
// the service and the monitor take, as weak ones. All three take these keys and no others.
func verifyRSA(algorithm int, e, n *big.Int, sig, data []byte) bool {
	if n.BitLen() < 512 || n.BitLen() > 4096 || e.BitLen() < 2 || e.BitLen() > 31 || e.Bit(0) == 0 || n.Bit(0) == 0 {
		return false
	}
	var digestInfo []byte // of the hash, in DER, up to the digest itself
	switch algorithm {
	case 8:
		h := sha256.Sum256(data)
		digestInfo = append([]byte("\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"), h[:]...)
	case 10:
		h := sha512.Sum512(data)
		digestInfo = append([]byte("\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"), h[:]...)
	default:
		h := sha1.Sum(data) // #nosec G401 -- algorithms 5 and 7 are SHA-1 (reported as a weak link)
		digestInfo = append([]byte("\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14"), h[:]...)
	}
	size := (n.BitLen() + 7) / 8
	s := new(big.Int).SetBytes(sig)
	if len(sig) != size || size < len(digestInfo)+11 || s.Cmp(n) >= 0 {
		return false
	}
	want := append([]byte{0, 1}, bytes.Repeat([]byte{0xff}, size-len(digestInfo)-3)...)
	want = append(append(want, 0), digestInfo...)
	return bytes.Equal(s.Exp(s, e, n).FillBytes(make([]byte, size)), want)
}

// VerifySignature checks a DNSSEC signature with the RFC 8624 algorithms: RSA (5, 7, 8, 10),
// ECDSA (13, 14), EdDSA (15, 16).
func VerifySignature(algorithm int, key, sig, data []byte) bool {
	switch algorithm {
	case 5, 7, 8, 10:
		if len(key) < 3 {
			return false
		}
		elen, rest := int(key[0]), key[1:]
		if key[0] == 0 {
			elen, rest = be16(key[1:]), key[3:]
		}
		if elen > len(rest) {
			return false
		}
		return verifyRSA(algorithm, new(big.Int).SetBytes(rest[:elen]), new(big.Int).SetBytes(rest[elen:]), sig, data)
	case 13, 14:
		curve, hash, size := elliptic.P256(), crypto.SHA256, 32
		if algorithm == 14 {
			curve, hash, size = elliptic.P384(), crypto.SHA384, 48
		}
		if len(sig) != 2*size || len(key) != 2*size {
			return false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, key...)) // checks the point is on the curve
		if err != nil {
			return false
		}
		h := hash.New()
		h.Write(data)
		return ecdsa.Verify(pub, h.Sum(nil), new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	case 15:
		return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, data, sig)
	case 16:
		return len(key) == ed448.PublicKeySize && ed448.Verify(key, data, sig, "")
	}
	return false
}

// signedData is what an RRSIG signs (RFC 4034 §3.1.8.1, §6; the RDATA of these types holds no names).
func signedData(sig rrsig, owner string, rtype, class int, rdatas [][]byte) []byte {
	l := labels(owner)
	if sig.labels < len(l) { // wildcard expansion (RFC 4035 §5.3.2)
		owner = strings.Join(append([]string{"*"}, l[len(l)-sig.labels:]...), ".")
	}
	head := NameWire(owner)
	head = binary.BigEndian.AppendUint16(head, uint16(rtype))
	head = binary.BigEndian.AppendUint16(head, uint16(class))
	head = binary.BigEndian.AppendUint32(head, sig.originalTTL)
	sorted := append([][]byte(nil), rdatas...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	out := append([]byte(nil), sig.signedPrefix...)
	for _, rd := range sorted {
		out = append(out, head...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
		out = append(out, rd...)
	}
	return out
}

// MinRSABits is the smallest DNSSEC RSA key not reported as weak.
const MinRSABits = 2048

// Weakness says why a DNSKEY uses an algorithm this project considers weak, or "" (as src/dnssec.ts).
func Weakness(rdata []byte) string {
	alg := int(rdata[3])
	switch alg {
	case 1:
		return "RSA/MD5 (alg 1)"
	case 3, 6:
		return fmt.Sprintf("DSA (alg %d)", alg)
	case 5, 7:
		return fmt.Sprintf("RSA/SHA-1 (alg %d)", alg)
	case 12:
		return "GOST (alg 12)"
	case 13:
		return "ECDSA P-256 (alg 13)"
	case 8, 10:
		key := rdata[4:]
		if len(key) < 3 {
			return fmt.Sprintf("RSA key of 0 bits (alg %d)", alg)
		}
		elen, off := int(key[0]), 1
		if key[0] == 0 {
			elen, off = be16(key[1:]), 3
		}
		if bits := new(big.Int).SetBytes(key[min(off+elen, len(key)):]).BitLen(); bits < MinRSABits {
			return fmt.Sprintf("RSA key of %d bits (alg %d)", bits, alg)
		}
	}
	return ""
}

// IsOwnZone is whether a zone is below the TLD: one the domain's owner (or a registrar for them) runs.
func IsOwnZone(zone string) bool { return zone != "." && strings.Contains(zone, ".") }

// WeakLink is a zone of a validated chain that uses a weak algorithm.
type WeakLink struct {
	Zone    string `json:"zone"`
	Problem string `json:"problem"`
}

// WeakText describes weak links.
func WeakText(links []WeakLink) string {
	parts := make([]string, len(links))
	for i, w := range links {
		parts[i] = w.Zone + ": " + w.Problem
	}
	return strings.Join(parts, "; ")
}

type rrset struct {
	class  int
	rdatas [][]byte
	sigs   []rrsig
}

type setKey struct {
	name  string
	rtype int
}

// Validator validates RRsets from a set of DNS messages against trust anchors, as of a time.
type Validator struct {
	at      uint32
	anchors []Anchor
	service bool // use only the algorithms that the service can check
	pool    map[setKey]*rrset
	denials []denial
	keys    map[string][][]byte
	dsTypes map[string]map[int]bool
	parent  map[string]string
}

// NewValidator pools the records of messages; at is a Unix time.
func NewValidator(messages [][]byte, at int64, anchors []Anchor) (*Validator, error) {
	v := &Validator{at: uint32(at), anchors: anchors, pool: map[setKey]*rrset{},
		keys: map[string][][]byte{}, dsTypes: map[string]map[int]bool{}, parent: map[string]string{}}
	for _, m := range messages {
		rrs, err := Records(m)
		if err != nil {
			return nil, err
		}
		denials := map[setKey]*rrset{}
		for _, rr := range rrs {
			k := setKey{rr.Name, rr.Type}
			var sig *rrsig
			if rr.Type == TypeRRSIG {
				s, err := parseRRSIG(rr)
				if err != nil {
					return nil, err
				}
				k.rtype, sig = s.covered, &s
			}
			addTo(v.pool, k, rr, sig)
			if (k.rtype == typeNSEC || k.rtype == typeNSEC3) && rr.Class == 1 {
				addTo(denials, k, rr, sig)
			}
		}
		for k, s := range denials {
			if len(s.rdatas) == 1 {
				v.denials = append(v.denials, denial{k, s})
			}
		}
	}
	return v, nil
}

// addTo adds a record to its RRset in pool, or a signature to the RRset it covers.
func addTo(pool map[setKey]*rrset, k setKey, rr RR, sig *rrsig) {
	s := pool[k]
	if s == nil {
		s = &rrset{class: rr.Class}
		pool[k] = s
	}
	switch {
	case sig != nil:
		s.sigs = append(s.sigs, *sig)
	case !slices.ContainsFunc(s.rdatas, func(d []byte) bool { return bytes.Equal(d, rr.RData) }):
		s.rdatas = append(s.rdatas, rr.RData)
	}
}

func (v *Validator) rrset(name string, rtype int) *rrset {
	if s := v.pool[setKey{name, rtype}]; s != nil {
		return s
	}
	return &rrset{class: 1}
}

func dot(zone string) string {
	if zone == "" {
		return "."
	}
	return zone
}

// verify checks an RRset with one of keys (or the signer's own zone keys), signed by signerZone
// if given; it returns the signer.
func (v *Validator) verify(name string, rtype int, keys [][]byte, signerZone *string, depth int) (string, error) {
	return v.verifySet(v.rrset(name, rtype), name, rtype, keys, signerZone, depth)
}

func (v *Validator) verifySet(rs *rrset, name string, rtype int, keys [][]byte, signerZone *string, depth int) (string, error) {
	if len(rs.rdatas) == 0 {
		return "", fail("no %d records for %s", rtype, dot(name))
	}
	reasons := map[string]bool{}
	for _, sig := range rs.sigs {
		if signerZone != nil && sig.signer != *signerZone {
			continue
		}
		if !inZone(name, sig.signer) || sig.labels > len(labels(name)) {
			reasons["signer does not cover the name"] = true
			continue
		}
		if !serialLE(sig.inception, v.at) || !serialLE(v.at, sig.expiration) {
			reasons["signature not valid at the check time"] = true
			continue
		}
		data := signedData(sig, name, rtype, rs.class, rs.rdatas)
		candidates := keys
		if len(candidates) == 0 {
			var err error
			if candidates, err = v.zoneKeys(sig.signer, depth); err != nil {
				return "", err
			}
		}
		for _, k := range candidates {
			if int(k[3]) == sig.algorithm && (!v.service || supported[sig.algorithm]) && KeyTag(k) == sig.keyTag && VerifySignature(sig.algorithm, k[4:], sig.signature, data) {
				return sig.signer, nil
			}
		}
		reasons[fmt.Sprintf("no key of %s verifies the signature (alg %d)", dot(sig.signer), sig.algorithm)] = true
	}
	list := make([]string, 0, len(reasons))
	for r := range reasons {
		list = append(list, r)
	}
	sort.Strings(list)
	why := strings.Join(list, "; ")
	if why == "" {
		why = "unsigned"
	}
	return "", fail("%s type %d: %s", dot(name), rtype, why)
}

// Validate validates an RRset and returns the zone that signed it.
func (v *Validator) Validate(name string, rtype int) (string, error) {
	return v.verify(name, rtype, nil, nil, 0)
}

func flags(k []byte) int { return be16(k) }

// zoneKeys returns a zone's validated DNSKEYs that may sign its data.
func (v *Validator) zoneKeys(zone string, depth int) ([][]byte, error) {
	if k, ok := v.keys[zone]; ok {
		return k, nil
	}
	if depth > 30 {
		return nil, fail("chain too deep")
	}
	var dnskeys [][]byte
	for _, k := range v.rrset(zone, TypeDNSKEY).rdatas {
		if len(k) > 4 && k[2] == 3 {
			dnskeys = append(dnskeys, k)
		}
	}
	if len(dnskeys) == 0 {
		return nil, fail("no DNSKEY for %s in the chain", dot(zone))
	}
	digests := map[int]bool{}
	var trusted [][]byte
	parent, hasParent := "", false
	if zone == "" {
		for _, k := range dnskeys {
			for _, a := range v.anchors {
				if KeyTag(k) == a.KeyTag && int(k[3]) == a.Algorithm && DSDigest("", k, a.DigestType) == a.Digest {
					trusted = append(trusted, k)
					break
				}
			}
		}
		if len(trusted) == 0 {
			return nil, fail("no root DNSKEY matches the trust anchor")
		}
	} else {
		ds := v.rrset(zone, TypeDS)
		if len(ds.rdatas) == 0 {
			return nil, fail("no DS for %s in the chain", zone)
		}
		var err error
		if parent, err = v.verifyDS(zone, depth); err != nil {
			return nil, err
		}
		hasParent = true
		for _, d := range ds.rdatas {
			if len(d) <= 4 {
				continue
			}
			tag, alg, dtype, digest := be16(d), int(d[2]), int(d[3]), hex.EncodeToString(d[4:])
			for _, k := range dnskeys {
				if KeyTag(k) == tag && int(k[3]) == alg && DSDigest(zone, k, dtype) == digest {
					trusted = append(trusted, k)
					digests[dtype] = true
				}
			}
		}
		if len(trusted) == 0 {
			return nil, fail("no DNSKEY of %s matches its DS in %s", zone, dot(parent))
		}
	}
	if _, err := v.verify(zone, TypeDNSKEY, trusted, &zone, depth); err != nil {
		return nil, err
	}
	var keys [][]byte
	for _, k := range dnskeys {
		if flags(k)&flagZone != 0 && flags(k)&flagRevoke == 0 {
			keys = append(keys, k)
		}
	}
	v.keys[zone] = keys
	v.dsTypes[zone] = digests
	if hasParent {
		v.parent[zone] = parent
	}
	return keys, nil
}

// verifyDS checks that a zone's DS RRset is signed by an ancestor (the parent side of the cut).
func (v *Validator) verifyDS(zone string, depth int) (string, error) {
	var signers []string
	seen := map[string]bool{}
	for _, s := range v.rrset(zone, TypeDS).sigs {
		if s.signer != zone && inZone(zone, s.signer) && !seen[s.signer] {
			seen[s.signer] = true
			signers = append(signers, s.signer)
		}
	}
	if len(signers) == 0 {
		return "", fail("DS for %s is not signed by a parent zone", zone)
	}
	sort.SliceStable(signers, func(i, j int) bool { return len(signers[i]) > len(signers[j]) })
	keys, err := v.zoneKeys(signers[0], depth+1)
	if err != nil {
		return "", err
	}
	return v.verify(zone, TypeDS, keys, &signers[0], depth)
}

// supported are the algorithms the service can check: all of RFC 8624's but Ed448.
var supported = map[int]bool{5: true, 7: true, 8: true, 10: true, 13: true, 14: true, 15: true}

// hasSupportedSignature is whether any signature over the RRset uses one of them.
func (v *Validator) hasSupportedSignature(name string, rtype int) bool {
	for _, s := range v.rrset(name, rtype).sigs {
		if supported[s.algorithm] {
			return true
		}
	}
	return false
}

// signedZoneOf is the deepest zone below the TLD that holds name and is proven signed, or "": also if that zone
// proves that it delegates the name without DNSSEC, as co.uk does for most domains below it.
func (v *Validator) signedZoneOf(name string) string {
	l := labels(name)
	for i := 0; i < len(l)-1; i++ {
		zone := strings.Join(l[i:], ".")
		if keys, err := v.zoneKeys(zone, 0); err == nil {
			if v.delegatesUnsigned(zone, keys, l[:i]) {
				return ""
			}
			return zone
		}
	}
	return ""
}

// WeakLinks are the weak links of the chain that validated signer, from it up to the root.
func (v *Validator) WeakLinks(signer string) []WeakLink {
	out := []WeakLink{}
	for zone, ok := signer, true; ok; zone, ok = v.parent[zone] {
		problems := map[string]bool{}
		for _, k := range v.keys[zone] {
			if p := Weakness(k); p != "" {
				problems[p] = true
			}
		}
		if zone != "" {
			strong := false
			for t := range v.dsTypes[zone] {
				strong = strong || t != 1
			}
			if !strong {
				problems["DS digest SHA-1 only"] = true
			}
		}
		list := make([]string, 0, len(problems))
		for p := range problems {
			list = append(list, p)
		}
		sort.Strings(list)
		for _, p := range list {
			out = append(out, WeakLink{dot(zone), p})
		}
	}
	return out
}
