// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// attributeNames are the attribute types a subject's text gives by name (docs/PROTOCOL.md §10.2).
var attributeNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
	"2.5.4.4": "SN", "2.5.4.42": "G", "2.5.4.43": "I", "2.5.4.12": "T", "0.9.2342.19200300.100.1.25": "DC",
	"1.2.840.113549.1.9.1": "E",
}

// isControl is whether a character could end a line, or hide in one: a subject must not have it, because
// it stands in a comment line above its certificate in a PEM bundle.
func isControl(c rune) bool {
	return c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x2028 || c == 0x2029
}

var errSubject = errors.New("its subject can't be written as text")

// attributeText decodes an attribute's string.
func attributeText(tag int, v []byte) (string, error) {
	var s string
	switch tag {
	case 0x0c: // UTF8String
		if !utf8.Valid(v) {
			return "", errSubject
		}
		s = string(v)
	case 0x12, 0x13, 0x16: // NumericString, PrintableString, IA5String
		if slices.ContainsFunc(v, func(b byte) bool { return b >= 0x80 }) {
			return "", errSubject
		}
		s = string(v)
	case 0x14: // T61String, read as Latin-1
		for _, b := range v {
			s += string(rune(b))
		}
	case 0x1e: // BMPString
		if len(v)%2 != 0 {
			return "", errSubject
		}
		for i := 0; i < len(v); i += 2 {
			c := rune(v[i])<<8 | rune(v[i+1])
			if utf16.IsSurrogate(c) {
				return "", errSubject
			}
			s += string(c)
		}
	default:
		return "", errSubject
	}
	if strings.ContainsFunc(s, isControl) {
		return "", errors.New("its subject has a control character")
	}
	return s, nil
}

func escapeValue(s string) string {
	var b strings.Builder
	for i, c := range s {
		if strings.ContainsRune(`,+"\<>;`, c) || (i == 0 && (c == ' ' || c == '#')) || (c == ' ' && i == len(s)-1) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// longOID writes an object identifier's arcs, however large the first.
func longOID(b []byte) string {
	var arcs []string
	v := new(big.Int)
	for _, x := range b {
		v.Or(v.Lsh(v, 7), big.NewInt(int64(x&0x7f)))
		if x&0x80 != 0 {
			continue
		}
		if len(arcs) == 0 {
			top := big.NewInt(min(new(big.Int).Div(v, big.NewInt(40)).Int64(), 2))
			arcs = append(arcs, top.String())
			v.Sub(v, new(big.Int).Mul(top, big.NewInt(40)))
		}
		arcs = append(arcs, v.String())
		v = new(big.Int)
	}
	return strings.Join(arcs, ".")
}

// SubjectText writes a Name (DER) as a release's manifest gives a certificate's subject.
func SubjectText(name []byte) (string, error) {
	root, err := readTLV(name, 0)
	if err != nil || root.end != len(name) {
		return "", errSubject
	}
	rdns, err := children(name, root)
	if err != nil {
		return "", errSubject
	}
	out := make([]string, len(rdns))
	for i, rdn := range rdns {
		attributes, err := children(name, rdn)
		if err != nil {
			return "", errSubject
		}
		texts := make([]string, len(attributes))
		for j, a := range attributes {
			parts, err := children(name, a)
			if err != nil || len(parts) != 2 {
				return "", errSubject
			}
			label := longOID(name[parts[0].body:parts[0].end])
			if short := attributeNames[label]; short != "" {
				label = short
			}
			value, err := attributeText(parts[1].tag, name[parts[1].body:parts[1].end])
			if err != nil {
				return "", err
			}
			texts[j] = label + "=" + escapeValue(value)
		}
		out[i] = strings.Join(texts, "+")
	}
	return strings.Join(out, ", "), nil
}

// isPlainPEM is whether a text is this one certificate in one PEM block, in lines of 64 characters, with
// nothing beside it but a line break at its end. PEM readers differ on what else they take.
func isPlainPEM(text string, der []byte) bool {
	b64 := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	b.WriteString("-----BEGIN CERTIFICATE-----\n")
	for i := 0; i < len(b64); i += 64 {
		b.WriteString(b64[i:min(i+64, len(b64))] + "\n")
	}
	b.WriteString("-----END CERTIFICATE-----")
	return strings.TrimSuffix(text, "\n") == b.String()
}

// Printable is text from elsewhere for a terminal: it can't move the cursor, start a line or turn the text around.
func Printable(text string) string {
	return strings.Map(func(c rune) rune {
		if !strconv.IsPrint(c) {
			return ' '
		}
		return c
	}, text)
}

// CommentLine is text for a comment line above a certificate. A subject with a control character is refused,
// so this changes nothing; if one got here anyway, it must not start another PEM block.
func CommentLine(text string) string {
	return strings.Map(func(c rune) rune {
		if isControl(c) {
			return ' '
		}
		return c
	}, text)
}
