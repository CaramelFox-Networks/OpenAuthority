package trustfmt

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/epochs"
	"github.com/caramelfox-networks/openauthority/client/internal/release"
)

func live(t *testing.T) []release.Certificate {
	raw, err := os.ReadFile("../release/testdata/live-release.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := release.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	e, k, _ := release.ParseEpochs(epochs.KnownEpochs)
	at, _ := release.ParseTime(r.Manifest.Checkpoint.Timestamp)
	v, err := release.Verify(r, e, k, at, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return v.Certificates // the exports were made with every filter at "any"
}

// The formats are byte for byte what the service exported for the same release.
func TestSameAsTheService(t *testing.T) {
	certs := live(t)
	for _, f := range Formats {
		want, err := os.ReadFile("testdata/live." + f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Build(f, certs)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s differs from the service's export:\n%s", f, got)
		}
	}
	if _, err := Build("jks", certs); err == nil {
		t.Error("unknown format accepted")
	}
	if !strings.HasPrefix(CertificatePEM(certs[0]), "-----BEGIN CERTIFICATE-----\nMII") {
		t.Error(CertificatePEM(certs[0]))
	}
}

func TestHelpers(t *testing.T) {
	if CN("O=Example, CN=Root CA, C=US") != "Root CA" || CN("O=Example") != "O=Example" {
		t.Error("CN")
	}
	if got := p11Quote(`a "b" 100% \ é`); got != `"a %22b%22 100%25 %5c %c3%a9"` {
		t.Error(got)
	}
	if got := DER(4, make([]byte, 300)); got[0] != 4 || got[1] != 0x82 || got[2] != 1 || got[3] != 44 {
		t.Errorf("%x", got[:4])
	}
	if got := Rejected([]string{"serverAuth", "emailProtection"}); len(got) != 1 {
		t.Error(got)
	}
	if _, err := P11Kit([]release.Certificate{{CAID: 1, DER: []byte{1}}}); err == nil {
		t.Error("bad certificate accepted")
	}
}
