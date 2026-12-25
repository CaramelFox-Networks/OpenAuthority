package store

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
	gone := Cert{SHA256: "ff", SHA1: "ab", Subject: "CN=Gone", PEM: old.PEM}
	r := &recorder{out: map[string]string{}}
	s, _ := New("macos", Options{Run: r.run})
	notes, err := s.Install(certs, []Cert{old, gone})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(notes, ",") != "Removed CN=Gone" {
		t.Error(notes)
	}
	want := []string{
		"security add-trusted-cert -d -r unspecified -k /Library/Keychains/System.keychain FILE",
		"security delete-certificate -Z AB /Library/Keychains/System.keychain",
		"security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain FILE",
		"security add-trusted-cert -d -r trustRoot -p ssl -p smime -k /Library/Keychains/System.keychain FILE",
	}
	if got := r.lines(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ran\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	r.calls = nil
	if notes, err := s.Remove([]Cert{gone}); err != nil || len(notes) != 1 || len(r.calls) != 2 {
		t.Error(notes, err, r.lines())
	}
	for _, fail := range []string{"security add-trusted-cert -d -r unspecified", "security delete-certificate"} {
		r := &recorder{fail: fail, out: map[string]string{"security find-certificate": "SHA-256 hash: FF\nSHA-1 hash: AB\n"}}
		s, _ := New("macos", Options{Run: r.run})
		if _, err := s.Install(certs, []Cert{gone}); err == nil || !strings.Contains(err.Error(), fail) {
			t.Errorf("%s: %v", fail, err)
		}
		if _, err := s.Remove([]Cert{gone}); err == nil {
			t.Errorf("%s: removed", fail)
		}
		if fail == "security add-trusted-cert -d -r unspecified" {
			for _, l := range r.lines() {
				if strings.HasPrefix(l, "security delete-certificate") {
					t.Errorf("deleted the certificate after its trust settings stayed: %v", r.lines())
				}
			}
		}
	}
	r = &recorder{fail: "security add-trusted-cert -d -r trustRoot"}
	s, _ = New("macos", Options{Run: r.run})
	if _, err := s.Install(certs, nil); err == nil || !strings.Contains(err.Error(), "CA ") {
		t.Error(err)
	}
}

// One CA that macOS can't read, between others: it is in no one's way, neither when it is put in nor when it is taken out.
func TestMacOSBadCertificate(t *testing.T) {
	certs := testCerts(t)
	bad := certs[0]
	bad.CAID, bad.FingerprintSHA256, bad.PEM = 9, "ee", "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----"
	bad.DER = []byte("bad")
	keychain := map[string]bool{}
	var confirm bool
	run := func(name string, args ...string) ([]byte, error) {
		if confirm {
			return []byte("The authorization was denied since no user interaction was possible."), errors.New("exit status 1")
		}
		switch args[0] {
		case "find-certificate":
			return []byte("SHA-1 hash: " + strings.Join(slices.Sorted(maps.Keys(keychain)), "\nSHA-1 hash: ")), nil
		case "delete-certificate":
			delete(keychain, args[2])
			return nil, nil
		}
		text, _ := os.ReadFile(args[len(args)-1])
		der, err := release.PEMToDER(strings.TrimSpace(string(text)))
		if err != nil {
			return []byte("Error reading file"), errors.New("exit status 1")
		}
		keychain[strings.ToUpper(fmt.Sprintf("%x", sha1.Sum(der)))] = true
		return nil, nil
	}
	s, _ := New("macos", Options{Run: run})
	_, err := s.Install([]release.Certificate{certs[0], bad, certs[1]}, nil)
	if err == nil || !strings.Contains(err.Error(), "CA 9: ") || len(keychain) != 2 {
		t.Fatal(err, keychain)
	}
	all := []Cert{Record(certs[0]), Record(bad), Record(certs[1])}
	all[1].SHA1 = "ee"
	// Nothing else is tried once macOS wants a person
	confirm = true
	if notes, err := s.Install(certs, all[:2]); err == nil || strings.Count(err.Error(), ConfirmHelp) != 1 || len(notes) != 0 {
		t.Error(notes, err)
	}
	confirm = false
	if notes, err := s.Install(certs[1:], all); err != nil || len(notes) != 2 || len(keychain) != 1 {
		t.Error(notes, err, keychain)
	}
	if notes, err := s.Remove(all); err != nil || len(notes) != 3 || len(keychain) != 0 {
		t.Error(notes, err, keychain)
	}
}

func TestReady(t *testing.T) {
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	there := func(f string) (string, error) { return f, nil }
	for _, c := range []struct {
		name string
		o    Options
		want string
	}{
		{"fedora", Options{LookPath: missing}, "this is not a fedora system, or update-ca-trust is not on the PATH"},
		{"fedora", Options{LookPath: missing, NoUpdate: true}, ""},
		{"fedora", Options{LookPath: there}, ""},
		{"macos", Options{LookPath: missing}, "this is not a macos system"},
		{"macos", Options{LookPath: there}, ""},
	} {
		s, err := New(c.name, c.o)
		if err != nil {
			t.Fatal(err)
		}
		if err := Ready(s); (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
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
			if strings.Contains(line, "trusted-cert") {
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
	// Other failures are reported as they are
	if needsConfirmation(errors.New("security add-trusted-cert: exit status 1: Error reading file f")) {
		t.Error("a bad file needs confirmation")
	}
}
