package store

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/trustfmt"
)

// TestIntegration installs two test CAs in this machine's real trust store and takes them out
// again. It changes the system, so it runs only with OA_STORE_INTEGRATION=1, as root or
// Administrator (CI runs it on throwaway runners).
func TestIntegration(t *testing.T) {
	if os.Getenv("OA_STORE_INTEGRATION") != "1" {
		t.Skip("set OA_STORE_INTEGRATION=1 to change this machine's trust store")
	}
	certs := testCerts(t)
	// Every command the store runs, logged with how long it took, and stopped after a minute: they
	// take seconds, and one that waits on something (a dialog no one answers) fails the test instead
	// of hanging it
	limit := ExecWithin(time.Minute)
	logged := func(name string, args ...string) ([]byte, error) {
		start := time.Now()
		out, err := limit(name, args...)
		t.Logf("%s %s: %v (%s)", name, strings.Join(args, " "), err, time.Since(start).Round(time.Millisecond))
		return out, err
	}
	s, err := New("auto", Options{Run: logged})
	if err != nil {
		t.Fatal(err)
	}
	var records []Cert
	for _, c := range certs {
		records = append(records, Record(c))
	}
	present := func() []bool {
		var out []bool
		for i, c := range certs {
			switch runtime.GOOS {
			case "linux":
				bundle := map[string]string{
					"debian": "/etc/ssl/certs/ca-certificates.crt", "fedora": "/etc/pki/tls/certs/ca-bundle.crt",
					"arch": "/etc/ssl/certs/ca-certificates.crt",
				}[s.Name()]
				text, err := os.ReadFile(bundle)
				if err != nil {
					t.Fatal(err)
				}
				body := strings.Split(strings.TrimSpace(c.PEM), "\n")[1]
				out = append(out, strings.Contains(string(text), body))
			case "darwin":
				text, err := limit("security", "find-certificate", "-a", "-Z", SystemKeychain)
				if err != nil {
					t.Fatal(err, string(text))
				}
				out = append(out, strings.Contains(string(text), strings.ToUpper(records[i].SHA1)))
			case "windows":
				w := s.(interface {
					installedUsage(string) ([]byte, bool, error)
				})
				usage, found, err := w.installedUsage(records[i].SHA1)
				if err != nil {
					t.Fatal(err)
				}
				if found && !bytes.Equal(usage, trustfmt.EKUSequence(c.TrustPurposes)) {
					t.Errorf("CA %d: Enhanced Key Usage %x", c.CAID, usage)
				}
				out = append(out, found)
			}
		}
		return out
	}
	t.Cleanup(func() { t.Log("cleanup"); s.Remove(records) })
	t.Log("install both")
	notes, err := s.Install(certs, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(notes)
	if got := present(); !got[0] || !got[1] {
		t.Fatalf("installed: %v", got)
	}
	if runtime.GOOS == "darwin" {
		trust, _ := limit("security", "dump-trust-settings", "-d")
		if !strings.Contains(string(trust), "OpenAuthority") && !strings.Contains(string(trust), "dns-ip-excluded") {
			t.Logf("admin trust settings:\n%s", trust)
		}
	}
	// Selecting only the first takes the second out
	t.Log("install the first")
	if _, err := s.Install(certs[:1], records); err != nil {
		t.Fatal(err)
	}
	if got := present(); !got[0] || got[1] {
		t.Fatalf("after deselecting the second: %v", got)
	}
	t.Log("remove")
	if _, err := s.Remove(records[:1]); err != nil {
		t.Fatal(err)
	}
	if got := present(); got[0] || got[1] {
		t.Fatalf("after removing: %v", got)
	}
	if runtime.GOOS == "darwin" {
		trust, _ := limit("security", "dump-trust-settings", "-d")
		t.Logf("admin trust settings after removing:\n%s", trust)
	}
}
