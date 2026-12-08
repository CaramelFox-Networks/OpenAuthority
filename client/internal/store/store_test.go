package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
)

// testCerts are two CAs from the conformance vectors: one trusted for S/MIME too.
func testCerts(t *testing.T) []release.Certificate {
	t.Helper()
	raw, err := os.ReadFile("../../../conformance/certificates.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Certificates []struct{ Name, PEM string } }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var out []release.Certificate
	for _, c := range v.Certificates {
		if c.Name != "dns-ip-excluded" && c.Name != "dns-email" {
			continue
		}
		der, err := release.PEMToDER(c.PEM)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(der)
		_, purposes := release.ScopeAndPurposes(der)
		out = append(out, release.Certificate{
			CAID: int64(len(out) + 1), Subject: "O=OpenAuthority Test, CN=OpenAuthority test " + c.Name,
			FingerprintSHA256: hex.EncodeToString(h[:]), TrustPurposes: purposes, PEM: c.PEM, DER: der,
		})
	}
	if len(out) != 2 {
		t.Fatalf("found %d test certificates", len(out))
	}
	return out
}

type recorder struct {
	calls [][]string
	out   map[string]string // output by command line prefix
	fail  string            // a command line prefix that fails
}

func (r *recorder) run(name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, append([]string{name}, args...))
	for prefix, out := range r.out {
		if strings.HasPrefix(line, prefix) {
			return []byte(out), nil
		}
	}
	if r.fail != "" && strings.HasPrefix(line, r.fail) {
		return []byte("it went wrong"), errors.New("exit status 1")
	}
	return nil, nil
}

func (r *recorder) lines() []string {
	var out []string
	for _, c := range r.calls {
		line := strings.Join(c, " ")
		// The temporary file's name changes every run
		if i := strings.LastIndex(line, " "+os.TempDir()); i > 0 {
			line = line[:i] + " FILE"
		}
		out = append(out, line)
	}
	return out
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	if n, _ := Detect("darwin", root); n != "macos" {
		t.Error(n)
	}
	if n, _ := Detect("windows", root); n != "windows" {
		t.Error(n)
	}
	if _, err := Detect("plan9", root); err == nil {
		t.Error("plan9")
	}
	if _, err := Detect("linux", root); err == nil {
		t.Error("an empty root")
	}
	for _, want := range []string{"debian", "arch", "fedora"} { // each marker wins over the ones before it
		if err := os.MkdirAll(filepath.Join(root, linuxSystems[want].marker), 0o755); err != nil {
			t.Fatal(err)
		}
		if n, err := Detect("linux", root); n != want || err != nil {
			t.Errorf("got %s %v, want %s", n, err, want)
		}
	}
	if _, err := New("solaris", Options{}); err == nil {
		t.Error("unknown system")
	}
	if s, err := New("auto", Options{Root: root}); err != nil || s.Name() != map[string]string{"linux": "fedora", "darwin": "macos", "windows": "windows"}[runtime.GOOS] {
		t.Error(s, err)
	}
	if _, err := New("auto", Options{Root: filepath.Join(root, "missing")}); runtime.GOOS == "linux" && err == nil {
		t.Error("nothing to detect")
	}
	if runtime.GOOS != "windows" {
		if _, err := New("windows", Options{}); err == nil {
			t.Error("windows store off Windows")
		}
	}
}

func TestLinuxP11Kit(t *testing.T) {
	certs := testCerts(t)
	for _, name := range []string{"fedora", "arch"} {
		root := t.TempDir()
		r := &recorder{}
		s, err := New(name, Options{Root: root, Run: r.run})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Install(certs, nil); err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Join(root, linuxSystems[name].path))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(text), "class: certificate\n") != 2 || strings.Count(string(text), "object-id: 2.5.29.37") != 2 {
			t.Error(string(text))
		}
		if _, err := s.Remove(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(root, linuxSystems[name].path)); !os.IsNotExist(err) {
			t.Error("not removed")
		}
		want := strings.Join(linuxSystems[name].update, " ")
		if got := r.lines(); len(got) != 2 || got[0] != want || got[1] != want {
			t.Errorf("%s ran %v", name, got)
		}
	}
	// A failed update, and no update
	r := &recorder{fail: "update-ca-trust"}
	s, _ := New("fedora", Options{Root: t.TempDir(), Run: r.run})
	if _, err := s.Install(certs, nil); err == nil || !strings.Contains(err.Error(), "update-ca-trust extract: exit status 1: it went wrong") {
		t.Error(err)
	}
	r = &recorder{}
	s, _ = New("arch", Options{Root: t.TempDir(), Run: r.run, NoUpdate: true})
	if _, err := s.Install(certs, nil); err != nil || len(r.calls) != 0 {
		t.Error(err, r.calls)
	}
	// A certificate p11-kit can't describe
	if _, err := s.Install([]release.Certificate{{DER: []byte{1}}}, nil); err == nil {
		t.Error("bad certificate")
	}
	// A root it can't write to
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o644)
	s, _ = New("arch", Options{Root: file, Run: r.run})
	if _, err := s.Install(certs, nil); err == nil {
		t.Error("unwritable root")
	}
}

func TestLinuxDebian(t *testing.T) {
	certs := testCerts(t)
	root := t.TempDir()
	r := &recorder{}
	s, _ := New("debian", Options{Root: root, Run: r.run})
	dir := filepath.Join(root, linuxSystems["debian"].path)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "stale.crt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o644)
	notes, err := s.Install(certs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if notes[0] != "Removed stale.crt" || !strings.Contains(notes[1], "every purpose") {
		t.Error(notes)
	}
	names, _ := os.ReadDir(dir)
	if len(names) != 3 {
		t.Errorf("%d files", len(names))
	}
	pem, _ := os.ReadFile(filepath.Join(dir, certs[0].FingerprintSHA256+".crt"))
	if !strings.HasPrefix(string(pem), "-----BEGIN CERTIFICATE-----\n") {
		t.Error(string(pem))
	}
	if _, err := s.Remove(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("not removed")
	}
	if got := r.lines(); len(got) != 2 || got[0] != "update-ca-certificates --fresh" {
		t.Error(got)
	}
	// Directories it can't use
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o644)
	s, _ = New("debian", Options{Root: file, Run: r.run})
	if _, err := s.Install(certs, nil); err == nil {
		t.Error("unwritable root")
	}
}

func TestMacOS(t *testing.T) {
	certs := testCerts(t)
	old := Record(certs[0])
	gone := Cert{SHA256: "ff", SHA1: "AB", Subject: "CN=Gone", PEM: old.PEM}
	stale := Cert{SHA256: "ee", SHA1: "CD", Subject: "CN=Stale", PEM: old.PEM}
	r := &recorder{out: map[string]string{"security find-certificate": "SHA-256 hash: 00\nSHA-1 hash: CD\n    \"alis\"<blob>=\"x\"\n"}}
	s, _ := New("macos", Options{Run: r.run})
	notes, err := s.Install(certs, []Cert{old, gone, stale})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(notes, ",") != "Removed CN=Gone,Removed CN=Stale" {
		t.Error(notes)
	}
	want := []string{
		"security find-certificate -a -Z /Library/Keychains/System.keychain",
		"security remove-trusted-cert -d FILE",
		"security remove-trusted-cert -d FILE",
		"security delete-certificate -Z CD /Library/Keychains/System.keychain",
		"security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain FILE",
		"security add-trusted-cert -d -r trustRoot -p ssl -p smime -k /Library/Keychains/System.keychain FILE",
	}
	if got := r.lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ran\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	r.calls = nil
	if notes, err := s.Remove([]Cert{stale}); err != nil || len(notes) != 1 || len(r.calls) != 3 {
		t.Error(notes, err, r.lines())
	}
	for _, fail := range []string{"security find-certificate", "security delete-certificate", "security add-trusted-cert"} {
		r := &recorder{out: map[string]string{}, fail: fail}
		if fail != "security find-certificate" {
			r.out["security find-certificate"] = "SHA-1 hash: CD\n"
		}
		s, _ := New("macos", Options{Run: r.run})
		if _, err := s.Install(certs, []Cert{stale}); err == nil || !strings.Contains(err.Error(), fail) {
			t.Errorf("%s: %v", fail, err)
		}
		if fail != "security add-trusted-cert" {
			if _, err := s.Remove([]Cert{stale}); err == nil {
				t.Errorf("%s: removed", fail)
			}
		}
	}
}

func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a", "b.txt")
	if err := WriteAtomic(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "two" {
		t.Error(string(b))
	}
	if err := WriteAtomic(filepath.Join(path, "c"), []byte("x"), 0o600); err == nil {
		t.Error("wrote under a file")
	}
	if err := os.MkdirAll(filepath.Join(dir, "d", "e"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(dir, "d"), []byte("x"), 0o600); err == nil {
		t.Error("replaced a directory")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("left %d entries", len(entries))
	}
}

func TestRunErrors(t *testing.T) {
	quiet := func(string, ...string) ([]byte, error) { return nil, errors.New("exit status 2") }
	if err := run(quiet, "x", "y"); err == nil || err.Error() != "x y: exit status 2" {
		t.Error(err)
	}
	if out, err := Exec("go", "version"); err != nil || !strings.HasPrefix(string(out), "go version") {
		t.Error(string(out), err)
	}
	// A command that runs past its time limit is stopped, not waited on
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OA_TEST_HANG", "1")
	start := time.Now()
	_, err = ExecWithin(500*time.Millisecond)(self, "-test.run=^TestHang$")
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 30*time.Second {
		t.Error(err, time.Since(start))
	}
}

// TestHang never finishes, as a command for the time limit test to stop.
func TestHang(t *testing.T) {
	if os.Getenv("OA_TEST_HANG") != "1" {
		t.Skip("a command for TestRunErrors")
	}
	time.Sleep(time.Hour)
}

// macOS wants an administrator to confirm trust settings changes. When no one does, the client
// says so and how to allow it, and doesn't delete a certificate whose trust settings it couldn't
// remove.
func TestMacOSConfirmation(t *testing.T) {
	certs := testCerts(t)
	stale := Record(certs[0])
	for _, failure := range []error{
		fmt.Errorf("%w after 5m0s", ErrTimeout),
		errors.New("exit status 1"), // with the output below
	} {
		var calls []string
		r := func(name string, args ...string) ([]byte, error) {
			line := strings.Join(append([]string{name}, args...), " ")
			calls = append(calls, line)
			switch {
			case strings.HasPrefix(line, "security find-certificate"):
				return []byte("SHA-1 hash: " + stale.SHA1 + "\n"), nil
			case strings.Contains(line, "trusted-cert"):
				return []byte("SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible."), failure
			}
			return nil, nil
		}
		s, _ := New("macos", Options{Run: r})
		if _, err := s.Install(certs, nil); err == nil || !strings.Contains(err.Error(), ConfirmHelp) {
			t.Errorf("install: %v", err)
		}
		calls = nil
		if _, err := s.Remove([]Cert{stale}); err == nil || !strings.Contains(err.Error(), ConfirmHelp) {
			t.Errorf("remove: %v", err)
		}
		for _, c := range calls {
			if strings.HasPrefix(c, "security delete-certificate") {
				t.Errorf("deleted the certificate after its trust settings stayed: %v", calls)
			}
		}
	}
	// Other failures to remove trust settings (they're gone already) don't stop the removal
	if needsConfirmation(errors.New("security remove-trusted-cert -d f: exit status 1: The specified item could not be found in the keychain.")) {
		t.Error("not found needs confirmation")
	}
}
