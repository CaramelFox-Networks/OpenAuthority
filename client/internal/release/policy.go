// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// CA key and signature algorithm policy (as src/certificates/key-policy.ts; docs/CA_POLICY.md):
// RSA of at least 3072 bits (a multiple of 8, exponent odd in [2^16+1, 2^31-1]) signing with
// SHA-256/384/512 as PKCS#1 v1.5 or PSS, or ECDSA P-384 signing with SHA-384. Algorithm
// identifiers must be exactly these encodings.
const (
	spkiRSA    = "300d06092a864886f70d0101010500"
	spkiP384   = "301006072a8648ce3d020106052b81040022"
	minRSABits = 3072
)

func pss(hashOID, salt string) string {
	return "304106092a864886f70d01010a3034a00f300d0609608648016503040" + hashOID +
		"0500a11c301a06092a864886f70d010108300d0609608648016503040" + hashOID + "0500a2030201" + salt
}

var (
	rsaSignatures = map[string]bool{
		"300d06092a864886f70d01010b0500": true, "300d06092a864886f70d01010c0500": true,
		"300d06092a864886f70d01010d0500": true, pss("201", "20"): true, pss("202", "30"): true, pss("203", "40"): true,
	}
	p384Signatures = map[string]bool{"300a06082a8648ce3d040303": true}
	keyNames       = map[string]string{
		"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "ECDSA",
		"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.10040.4.1": "DSA",
	}
	curveNames     = map[string]string{"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
	signatureNames = map[string]string{
		"1.2.840.113549.1.1.2": "md2WithRSAEncryption", "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
		"1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
		"1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
		"1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
		"1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
		"1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
		"1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
		"1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
	}
	brokenSignatures = map[string]bool{
		"1.2.840.113549.1.1.2": true, "1.2.840.113549.1.1.4": true, "1.2.840.113549.1.1.5": true,
		"1.2.840.10045.4.1": true, "1.2.840.10040.4.3": true,
	}
)

// tlv is a DER element: its tag, where it starts, where its content starts, and where it ends.
type tlv struct{ tag, start, body, end int }

var errDER = errors.New("bad DER")

// readTLV reads the element at i, as DER writes it: a tag in one byte, and the shortest form of length.
func readTLV(b []byte, i int) (tlv, error) {
	if i+2 > len(b) || b[i]&0x1f == 0x1f {
		return tlv{}, errDER
	}
	tag, n, j := int(b[i]), int(b[i+1]), i+2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k < 1 || k > 4 || j+k > len(b) {
			return tlv{}, errDER
		}
		n = 0
		for _, x := range b[j : j+k] {
			n = n<<8 | int(x)
		}
		if n < 0x80 || b[j] == 0 {
			return tlv{}, errDER
		}
		j += k
	}
	if n < 0 || j+n > len(b) {
		return tlv{}, errDER
	}
	return tlv{tag, i, j, j + n}, nil
}

func children(b []byte, el tlv) ([]tlv, error) {
	var out []tlv
	for i := el.body; i < el.end; {
		c, err := readTLV(b, i)
		if err != nil {
			return nil, err
		}
		if c.end > el.end {
			return nil, errDER
		}
		out = append(out, c)
		i = c.end
	}
	return out, nil
}

func oidString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	first := int(b[0])
	top := min(first/40, 2)
	parts := []string{strconv.Itoa(top), strconv.Itoa(first - 40*top)}
	v := 0
	for _, x := range b[1:] {
		v = v<<7 | int(x&0x7f)
		if x&0x80 == 0 {
			parts = append(parts, strconv.Itoa(v))
			v = 0
		}
	}
	return strings.Join(parts, ".")
}

func rsaKeyProblem(key []byte) string {
	seq, err := readTLV(key, 0)
	var parts []tlv
	if err == nil && seq.end == len(key) {
		parts, err = children(key, seq)
	}
	if err != nil || seq.end != len(key) || len(parts) < 2 {
		return "the RSA public key can't be parsed"
	}
	n := new(big.Int).SetBytes(key[parts[0].body:parts[0].end])
	e := new(big.Int).SetBytes(key[parts[1].body:parts[1].end])
	bits := n.BitLen()
	if bits < minRSABits {
		return fmt.Sprintf("RSA keys must be at least %d bits (this one is %d)", minRSABits, bits)
	}
	if bits%8 != 0 {
		return fmt.Sprintf("RSA key sizes must be a multiple of 8 bits (this one is %d)", bits)
	}
	if e.Bit(0) == 0 || e.Cmp(big.NewInt(65537)) < 0 || e.BitLen() > 31 {
		return "the RSA public exponent must be odd and between 2^16+1 and 2^31-1"
	}
	return ""
}

// KeyPolicyProblem says why a CA certificate's key or signature algorithm is not accepted, or "".
func KeyPolicyProblem(der []byte) string {
	type parsed struct {
		tbsSig, sig, keyAlg, key []byte
		keyOID, sigOID           string
		spkiAlg                  tlv
	}
	parse := func() (p parsed, err error) {
		cert, err := readTLV(der, 0)
		if err != nil {
			return p, err
		}
		top, err := children(der, cert)
		if err != nil || len(top) < 2 {
			return p, errDER
		}
		t, err := children(der, top[0])
		if err != nil || len(t) < 6 {
			return p, errDER
		}
		i := 0
		if t[0].tag == 0xa0 {
			i = 1
		}
		if len(t) < i+6 {
			return p, errDER
		}
		p.tbsSig = der[t[i+1].start:t[i+1].end]
		spki, err := children(der, t[i+5])
		if err != nil || len(spki) < 2 {
			return p, errDER
		}
		p.spkiAlg = spki[0]
		alg, err := children(der, spki[0])
		if err != nil || len(alg) < 1 {
			return p, errDER
		}
		p.keyOID = oidString(der[alg[0].body:alg[0].end])
		sigAlg, err := children(der, top[1])
		if err != nil || len(sigAlg) < 1 || spki[1].body >= spki[1].end {
			return p, errDER
		}
		p.sigOID = oidString(der[sigAlg[0].body:sigAlg[0].end])
		p.sig = der[top[1].start:top[1].end]
		p.keyAlg = der[spki[0].start:spki[0].end]
		p.key = der[spki[1].body+1 : spki[1].end] // BIT STRING: skip the unused-bits byte
		return p, nil
	}
	p, err := parse()
	if err != nil {
		return "the certificate can't be parsed"
	}
	var allowed map[string]bool
	switch hex.EncodeToString(p.keyAlg) {
	case spkiRSA:
		if why := rsaKeyProblem(p.key); why != "" {
			return why
		}
		allowed = rsaSignatures
	case spkiP384:
		if len(p.key) != 97 || p.key[0] != 4 {
			return "ECDSA public keys must be uncompressed points"
		}
		allowed = p384Signatures
	default:
		name := keyNames[p.keyOID]
		if name == "" {
			name = p.keyOID
		}
		switch name {
		case "RSA", "RSA-PSS":
			return "RSA keys must use the rsaEncryption algorithm identifier with NULL parameters"
		case "ECDSA":
			curve := "no named curve"
			if params, err := children(der, p.spkiAlg); err == nil && len(params) > 1 && params[1].tag == 0x06 {
				curve = oidString(der[params[1].body:params[1].end])
			}
			if n, ok := curveNames[curve]; ok {
				curve = n
			}
			return fmt.Sprintf("ECDSA %s keys are not accepted (use P-384)", curve)
		}
		return fmt.Sprintf("%s keys are not accepted (use RSA of at least %d bits or ECDSA P-384)", name, minRSABits)
	}
	if allowed[hex.EncodeToString(p.sig)] {
		if !bytes.Equal(p.sig, p.tbsSig) {
			return "the certificate's inner and outer signature algorithms differ"
		}
		return ""
	}
	name := signatureNames[p.sigOID]
	if name == "" {
		name = p.sigOID
	}
	switch {
	case brokenSignatures[p.sigOID]:
		return name + " signatures are not accepted"
	case hex.EncodeToString(p.keyAlg) == spkiP384:
		return fmt.Sprintf("ECDSA P-384 keys must sign with ecdsa-with-SHA384 (this certificate uses %s)", name)
	case p.sigOID == "1.2.840.113549.1.1.10":
		return "RSASSA-PSS must use SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, and a salt as long as the hash"
	case p.sigOID == "1.2.840.113549.1.1.11", p.sigOID == "1.2.840.113549.1.1.12", p.sigOID == "1.2.840.113549.1.1.13":
		return "RSA PKCS#1 v1.5 signature algorithms must have NULL parameters"
	}
	return fmt.Sprintf("RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses %s)", name)
}

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

// SelfSignedProblem says why a CA certificate is not a root that signed itself, or "": issuer
// and subject are the same name, the signature verifies with the certificate's own key, a Key Usage
// extension, if present, allows keyCertSign, and its Basic Constraints say that it is a CA.
func SelfSignedProblem(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "it can't be parsed"
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return "its issuer and subject differ"
	}
	if cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return "its signature does not verify with its own key"
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidKeyUsage) && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return "its Key Usage does not allow keyCertSign"
		}
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return "its Basic Constraints don't say that it is a CA"
	}
	return ""
}

// ScopeAndPurposes returns, from the certificate itself (as src/certificate.ts and
// src/trust/release.ts), its IP scope — "permitted" (permitted IP ranges), "excluded" (none
// permitted, 0.0.0.0/0 and ::/0 excluded) or "unconstrained" — and its trust purposes: TLS server
// and client, plus S/MIME only with permitted email constraints.
func ScopeAndPurposes(der []byte) (string, []string) {
	cert, err := x509.ParseCertificate(der)
	if err != nil { // unreadable: no constraints
		cert = &x509.Certificate{}
	}
	scope := "unconstrained"
	all4, all6 := false, false
	for _, n := range cert.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		all4 = all4 || (ones == 0 && bits == 32) // (whatever the address: the mask leaves nothing of it)
		all6 = all6 || (ones == 0 && bits == 128)
	}
	if len(cert.PermittedIPRanges) > 0 {
		scope = "permitted"
	} else if all4 && all6 {
		scope = "excluded"
	}
	purposes := []string{"serverAuth", "clientAuth"}
	if len(cert.PermittedEmailAddresses) > 0 {
		purposes = append(purposes, "emailProtection")
	}
	return scope, purposes
}
