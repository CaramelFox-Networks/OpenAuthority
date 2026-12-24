// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package trustfmt writes a release's certificates as trust stores, byte for byte as the
// service's exports (src/trust/trust-formats.ts): a PEM bundle, OpenSSL TRUSTED CERTIFICATEs,
// and p11-kit trust objects. The last two carry each CA's trust purposes, so code signing (and
// S/MIME, unless its name constraints allow it) is refused.
package trustfmt

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
)

// EKU are the extended key usage OIDs of the trust purposes.
var EKU = map[string]string{
	"serverAuth": "1.3.6.1.5.5.7.3.1", "clientAuth": "1.3.6.1.5.5.7.3.2",
	"codeSigning": "1.3.6.1.5.5.7.3.3", "emailProtection": "1.3.6.1.5.5.7.3.4",
}

// Formats are the names of the formats Build writes.
var Formats = []string{"openssl", "p11-kit", "pem"}

// Build writes certs in the named format.
func Build(format string, certs []release.Certificate) (string, error) {
	switch format {
	case "pem":
		return release.PEMBundle(certs), nil
	case "openssl":
		return OpenSSL(certs), nil
	case "p11-kit":
		return P11Kit(certs)
	}
	return "", fmt.Errorf("unknown format %q (use %s)", format, strings.Join(Formats, ", "))
}

// DER encodes one element.
func DER(tag byte, body []byte) []byte {
	n := len(body)
	var length []byte
	switch {
	case n < 0x80:
		length = []byte{byte(n)}
	default:
		var b []byte
		for x := n; x > 0; x >>= 8 {
			b = append([]byte{byte(x)}, b...)
		}
		length = append([]byte{0x80 | byte(len(b))}, b...)
	}
	return append(append([]byte{tag}, length...), body...)
}

// OID encodes a dotted object identifier.
func OID(dotted string) []byte {
	var arcs []uint64
	for _, p := range strings.Split(dotted, ".") {
		var v uint64
		fmt.Sscan(p, &v)
		arcs = append(arcs, v)
	}
	out := []byte{byte(40*arcs[0] + arcs[1])}
	for _, arc := range arcs[2:] {
		chunk := []byte{byte(arc & 0x7f)}
		for v := arc >> 7; v > 0; v >>= 7 {
			chunk = append([]byte{0x80 | byte(v&0x7f)}, chunk...)
		}
		out = append(out, chunk...)
	}
	return DER(0x06, out)
}

// EKUSequence is the DER SEQUENCE OF the purposes' OIDs.
func EKUSequence(purposes []string) []byte {
	var body []byte
	for _, p := range purposes {
		body = append(body, OID(EKU[p])...)
	}
	return DER(0x30, body)
}

var cnPattern = regexp.MustCompile(`CN=([^,]+)`)

// CN is a subject's common name, as extractCN in src/certificates/parsing.ts.
func CN(subject string) string {
	if m := cnPattern.FindStringSubmatch(subject); m != nil {
		return m[1]
	}
	return subject
}

func pemBlock(label string, der []byte) string {
	b64 := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\n")
	for i := 0; i < len(b64); i += 64 {
		b.WriteString(b64[i:min(i+64, len(b64))] + "\n")
	}
	b.WriteString("-----END " + label + "-----\n")
	return b.String()
}

// Rejected are the purposes a CA is explicitly distrusted for: code signing always, and S/MIME
// unless it is trusted for it.
func Rejected(purposes []string) []string {
	for _, p := range purposes {
		if p == "emailProtection" {
			return []string{"codeSigning"}
		}
	}
	return []string{"codeSigning", "emailProtection"}
}

// OpenSSL writes OpenSSL TRUSTED CERTIFICATEs (as buildOpenSSLTrusted): each certificate followed
// by X509_CERT_AUX { trust, reject [0], alias }.
func OpenSSL(certs []release.Certificate) string {
	out := make([]string, len(certs))
	for i, c := range certs {
		var reject []byte
		for _, p := range Rejected(c.TrustPurposes) {
			reject = append(reject, OID(EKU[p])...)
		}
		aux := DER(0x30, append(append(EKUSequence(c.TrustPurposes), DER(0xa0, reject)...), DER(0x0c, []byte(CN(c.Subject)))...))
		out[i] = fmt.Sprintf("# %s\n# Trusted for: %s\n", release.CommentLine(c.Subject), strings.Join(c.TrustPurposes, ", ")) +
			pemBlock("TRUSTED CERTIFICATE", append(append([]byte(nil), c.DER...), aux...))
	}
	return strings.Join(out, "\n")
}

func p11Quote(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range []byte(text) {
		if c >= 0x20 && c < 0x7f && c != '"' && c != '%' && c != '\\' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// P11Kit writes p11-kit trust objects (as buildP11Kit): each certificate, and an extended key
// usage extension stapled to its key that limits it to its purposes.
func P11Kit(certs []release.Certificate) (string, error) {
	out := make([]string, len(certs))
	for i, c := range certs {
		cert, err := x509.ParseCertificate(c.DER)
		if err != nil {
			return "", fmt.Errorf("CA %d: %w", c.CAID, err)
		}
		ext := DER(0x30, append(append(OID("2.5.29.37"), 0x01, 0x01, 0xff), DER(0x04, EKUSequence(c.TrustPurposes))...))
		var value strings.Builder
		for _, b := range ext {
			fmt.Fprintf(&value, "%%%02x", b)
		}
		label := p11Quote(CN(c.Subject))
		out[i] = strings.Join([]string{
			"[p11-kit-object-v1]", "label: " + label, "class: certificate", "certificate-type: x-509",
			"trusted: true", "modifiable: false", strings.TrimRight(pemBlock("CERTIFICATE", c.DER), "\n"), "",
			"[p11-kit-object-v1]", "label: " + label, "class: x-certificate-extension", "object-id: 2.5.29.37",
			`value: "` + value.String() + `"`, "modifiable: false",
			strings.TrimRight(pemBlock("PUBLIC KEY", cert.RawSubjectPublicKeyInfo), "\n"), "",
		}, "\n")
	}
	return strings.Join(out, "\n"), nil
}

// CertificatePEM is one certificate as a PEM file.
func CertificatePEM(c release.Certificate) string { return pemBlock("CERTIFICATE", c.DER) }
