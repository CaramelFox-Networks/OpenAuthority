package store

import (
	"bytes"
	"os"
	"os/exec"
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
	var records []Cert
	for _, c := range certs {
		records = append(records, Record(c))
	}
	// Where no one can confirm a change to macOS's trust settings (GitHub's macOS runners, which also
	// refuse to allow the changes without confirmation), the client must say so and stop, not wait
	if os.Getenv("OA_STORE_UNCONFIRMED") == "1" {
		s, err := New("auto", Options{Timeout: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := s.Install(certs, nil); err == nil || !strings.Contains(err.Error(), ConfirmHelp) {
			t.Fatalf("install: %v", err)
		}
		if _, err := s.Remove(records); err == nil || !strings.Contains(err.Error(), ConfirmHelp) {
			t.Fatalf("remove: %v", err)
		}
		if d := time.Since(start); d > 2*time.Minute {
			t.Errorf("took %s", d)
		}
		return
	}
	s, err := New("auto", Options{})
	if err != nil {
		t.Fatal(err)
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
				text, err := exec.Command("security", "find-certificate", "-a", "-Z", SystemKeychain).CombinedOutput()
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
	t.Cleanup(func() { s.Remove(records) })
	notes, err := s.Install(certs, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(notes)
	if got := present(); !got[0] || !got[1] {
		t.Fatalf("installed: %v", got)
	}
	if runtime.GOOS == "darwin" {
		trust, _ := exec.Command("security", "dump-trust-settings", "-d").CombinedOutput()
		if !strings.Contains(string(trust), "OpenAuthority") && !strings.Contains(string(trust), "dns-ip-excluded") {
			t.Logf("admin trust settings:\n%s", trust)
		}
	}
	// Selecting only the first takes the second out
	if _, err := s.Install(certs[:1], records); err != nil {
		t.Fatal(err)
	}
	if got := present(); !got[0] || got[1] {
		t.Fatalf("after deselecting the second: %v", got)
	}
	if _, err := s.Remove(records[:1]); err != nil {
		t.Fatal(err)
	}
	if got := present(); got[0] || got[1] {
		t.Fatalf("after removing: %v", got)
	}
}
