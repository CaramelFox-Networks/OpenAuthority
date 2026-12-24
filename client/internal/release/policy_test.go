package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func makeCert(t *testing.T, edit func(tmpl, parent *x509.Certificate)) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	parent := tmpl
	if edit != nil {
		parent = &x509.Certificate{Subject: tmpl.Subject}
		*parent = *tmpl
		edit(tmpl, parent)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSelfSignedProblem(t *testing.T) {
	if why := SelfSignedProblem(makeCert(t, nil)); why != "" {
		t.Error(why)
	}
	if why := SelfSignedProblem([]byte{0x30, 0}); why != "it can't be parsed" {
		t.Error(why)
	}
	other := makeCert(t, func(tmpl, parent *x509.Certificate) { parent.Subject = pkix.Name{CommonName: "Someone Else"} })
	if why := SelfSignedProblem(other); why != "its issuer and subject differ" {
		t.Error(why)
	}
	bad := makeCert(t, nil)
	bad[len(bad)-5] ^= 1
	if why := SelfSignedProblem(bad); why != "its signature does not verify with its own key" {
		t.Error(why)
	}
	noSign := makeCert(t, func(tmpl, parent *x509.Certificate) {
		tmpl.KeyUsage, tmpl.IsCA, tmpl.BasicConstraintsValid = x509.KeyUsageDigitalSignature, false, false
	})
	if why := SelfSignedProblem(noSign); why != "its Key Usage does not allow keyCertSign" {
		t.Error(why)
	}
	for _, stated := range []bool{false, true} { // no Basic Constraints, and cA false
		notCA := makeCert(t, func(tmpl, parent *x509.Certificate) {
			tmpl.KeyUsage, tmpl.IsCA, tmpl.BasicConstraintsValid = 0, false, stated
		})
		if why := SelfSignedProblem(notCA); why != "its Basic Constraints don't say that it is a CA" {
			t.Error(why)
		}
	}
}

func TestScopeAndPurposesGenerated(t *testing.T) {
	_, all4, _ := net.ParseCIDR("0.0.0.0/0")
	_, all6, _ := net.ParseCIDR("::/0")
	der := makeCert(t, func(tmpl, parent *x509.Certificate) {
		tmpl.ExcludedIPRanges = []*net.IPNet{all4, all6}
		tmpl.PermittedEmailAddresses = []string{"example.com"}
	})
	if scope, purposes := ScopeAndPurposes(der); scope != "excluded" || len(purposes) != 3 {
		t.Error(scope, purposes)
	}
	if scope, purposes := ScopeAndPurposes([]byte{1}); scope != "unconstrained" || len(purposes) != 2 {
		t.Error(scope, purposes)
	}
}

func TestKeyPolicyMalformed(t *testing.T) {
	for _, der := range [][]byte{
		nil, {0x30}, {0x30, 0x85, 1, 1, 1, 1, 1}, {0x30, 0x81}, {0x30, 0x05, 1},
		{0x30, 0x02, 0x30, 0x00},                         // no signature algorithm
		{0x30, 0x06, 0x30, 0x00, 0x30, 0x00, 0x03, 0x00}, // an empty TBS
		{0x30, 0x04, 0x30, 0x02, 0x30, 0x05},             // a child that runs past its parent
	} {
		if why := KeyPolicyProblem(der); why != "the certificate can't be parsed" {
			t.Errorf("%x: %s", der, why)
		}
	}
	if why := rsaKeyProblem([]byte{0x30, 0x03, 0x02, 0x01, 0x01, 0x00}); why != "the RSA public key can't be parsed" {
		t.Error(why)
	}
	if oidString(nil) != "" || oidString([]byte{0x2a, 0x86, 0x48}) != "1.2.840" {
		t.Error("oidString")
	}
	// An ECDSA key with explicit (not named) curve parameters
	der := makeCert(t, nil)
	i := strings.Index(string(der), "\x06\x05\x2b\x81\x04\x00\x22")
	if i < 0 {
		t.Fatal("no P-384 OID")
	}
	der[i] = 0x05 // the curve OID becomes something else that isn't an OID
	if why := KeyPolicyProblem(der); why != "ECDSA no named curve keys are not accepted (use P-384)" {
		t.Error(why)
	}
}
