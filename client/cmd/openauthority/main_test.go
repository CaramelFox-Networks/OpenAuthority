package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/dnssec"
	"github.com/caramelfox-networks/openauthority/client/internal/release"
	"github.com/caramelfox-networks/openauthority/client/internal/store"
)

const testdata = "../../internal/release/testdata/"

type harness struct {
	t        *testing.T
	release  []byte
	served   map[string][]byte // extra URL suffixes
	failURL  string
	admin    bool
	out, err bytes.Buffer
	now      time.Time
	dir      string
}

func newHarness(t *testing.T) *harness {
	raw, err := os.ReadFile(testdata + "live-release.json")
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, release: raw, served: map[string][]byte{}, admin: true,
		now: time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC), dir: t.TempDir()}
}

func (h *harness) env() env {
	return env{
		get: func(u string) ([]byte, error) {
			if h.failURL != "" && strings.Contains(u, h.failURL) {
				return nil, errors.New("GET " + u + ": HTTP 503")
			}
			switch {
			case strings.HasSuffix(u, "/export?format=json"):
				return h.release, nil
			case strings.Contains(u, "/evidence/"):
				return os.ReadFile(testdata + "evidence/" + u[strings.LastIndex(u, "/")+1:] + ".json")
			}
			for suffix, body := range h.served {
				if strings.Contains(u, suffix) {
					return body, nil
				}
			}
			return nil, errors.New("GET " + u + ": HTTP 404")
		},
		now: func() time.Time { return h.now }, out: &h.out, err: &h.err, goos: "linux",
		isAdmin: func() bool { return h.admin }, anchors: dnssec.RootAnchors,
		newStore: func(name string, o store.Options) (store.Store, error) {
			if name == "broken" {
				return broken{}, nil
			}
			if name == "flaky" {
				return &flaky, nil
			}
			return store.New(name, o)
		},
	}
}

// broken is a store whose every change fails.
type broken struct{}

func (broken) Name() string { return "broken" }
func (broken) Install([]release.Certificate, []store.Cert) ([]string, error) {
	return []string{"a note"}, errors.New("access denied")
}
func (broken) Remove([]store.Cert) ([]string, error) { return nil, errors.New("access denied") }

// flaky is a store like those of macOS and Windows, that takes CAs out one by one, unless it is denied.
type flakyStore struct {
	trusted map[string]bool
	deny    bool
	during  func() // what happens while it installs
}

var flaky flakyStore

func (*flakyStore) Name() string { return "flaky" }
func (s *flakyStore) Install(chosen []release.Certificate, previous []store.Cert) ([]string, error) {
	if s.during != nil {
		s.during()
	}
	keep := map[string]bool{}
	for _, c := range chosen {
		keep[c.FingerprintSHA256] = true
	}
	for _, p := range previous {
		if !keep[p.SHA256] {
			if s.deny {
				return nil, errors.New("authorization was denied")
			}
			delete(s.trusted, p.SHA256)
		}
	}
	for c := range keep {
		s.trusted[c] = true
	}
	return nil, nil
}
func (s *flakyStore) Remove([]store.Cert) ([]string, error) { return nil, nil }

func (h *harness) run(args ...string) int {
	h.out.Reset()
	h.err.Reset()
	return run(args, h.env())
}

func (h *harness) path(name string) string { return filepath.Join(h.dir, name) }

func (h *harness) expect(code int, want string, args ...string) {
	h.t.Helper()
	got := h.run(args...)
	text := h.out.String() + h.err.String()
	if got != code || !strings.Contains(text, want) {
		h.t.Fatalf("%v: exit %d, want %d with %q:\n%s", args, got, code, want, text)
	}
}

func TestCommands(t *testing.T) {
	h := newHarness(t)
	h.expect(0, "openauthority dev (linux/", "version")
	h.expect(0, "Usage:", "help")
	h.expect(2, "Usage:")
	h.expect(2, `unknown command "fly"`, "fly")
	h.expect(0, "-max-age-hours", "verify", "-h")
	h.expect(2, "flag provided but not defined", "verify", "--nope")
	h.expect(2, "unexpected arguments: extra", "verify", "extra")
	h.expect(2, "--dnssec must be one of any, proven", "verify", "--dnssec", "maybe")
	h.expect(2, "--format must be one of", "install", "--output", "x", "--format", "jks")
	h.expect(2, "--ip-scope must be one of", "install", "--ip-scope", "some")
	h.expect(2, "--purpose must be one of", "install", "--purpose", "web")
}

func TestVerify(t *testing.T) {
	h := newHarness(t)
	h.expect(0, "Verified release for checkpoint 428 (tree size 448, 2026-12-08T15:30:25.549Z): 2 CA(s), release format 5", "verify")
	if !strings.Contains(h.out.String(), "warning: CA 3 caramelfox.net: net: ECDSA P-256 (alg 13)") {
		t.Error(h.out.String())
	}
	h.expect(0, "Verified", "verify", "--dnssec", "proven", "--api", "https://example.test/api/")
	h.expect(0, "Verified", "verify", "--release", testdata+"live-release.json", "--save-release", h.path("saved.json"))
	saved, _ := os.ReadFile(h.path("saved.json"))
	if r, err := release.Parse(saved); err != nil || r.Manifest.Checkpoint.ID != 428 {
		t.Fatal(err)
	}

	// Not verified
	h.now = h.now.Add(72 * time.Hour)
	h.expect(1, "FAILED: the release does not verify: the release is stale", "verify")
	h.expect(0, "Verified", "verify", "--max-age-hours", "100")
	h.now = h.now.Add(-72 * time.Hour)
	h.release = bytes.Replace(h.release, []byte(`"ip_scope": "excluded"`), []byte(`"ip_scope": "permitted"`), 1)
	h.expect(1, "manifestSha256 is not the SHA-256 of the manifest", "verify")
	h.release = []byte("[]")
	h.expect(1, "FAILED: the release does not verify: not a JSON object", "verify")

	// Errors
	h = newHarness(t)
	h.failURL = "/export"
	h.expect(2, "error: GET https://openauthority.dev/api/export?format=json: HTTP 503", "verify")
	h.expect(2, "error: open", "verify", "--release", h.path("missing.json"))
	h.expect(2, "error: open", "verify", "--epochs", h.path("missing.json"))
	os.WriteFile(h.path("epochs.json"), []byte("{}"), 0o644)
	h.expect(2, "log_public_key is not an ECDSA P-256 key", "verify", "--epochs", h.path("epochs.json"))
	h.failURL = "/evidence/"
	h.expect(1, "its DNSSEC status caramelfox.net: claimed proven, but its evidence is not retrievable", "verify", "--dnssec", "proven")
	os.WriteFile(h.path("file"), nil, 0o644)
	h.expect(2, "error:", "verify", "--save-release", h.path("file/saved.json"))
}

func writeState(t *testing.T, path string, s State) {
	raw, _ := json.Marshal(s)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestState(t *testing.T) {
	h := newHarness(t)
	state := h.path("state.json")
	h.expect(0, "Verified", "verify", "--state", state)
	s, _ := loadState(state)
	if s.Checkpoint == nil || s.Checkpoint.ID != 428 || s.Installed != nil {
		t.Fatalf("%+v", s)
	}
	h.expect(0, "Verified", "verify", "--state", state) // the same checkpoint again

	// The log went back
	writeState(t, state, State{Checkpoint: &release.StateCheckpoint{ID: 500, TreeSize: 600}})
	h.expect(1, "the log went back: checkpoint 428 (size 448) after checkpoint 500 (size 600) last time", "verify", "--state", state)

	// An older checkpoint: the log must provably extend it
	old := State{Checkpoint: &release.StateCheckpoint{ID: 427, TreeSize: 447, RootHash: strings.Repeat("ab", 32)}}
	writeState(t, state, old)
	h.served["/transparency/consistency?newSize=448&oldSize=447"] = []byte(`{"proof": {"proof": ["` + strings.Repeat("cd", 32) + `"]}}`)
	h.expect(1, "the log at size 448 does not extend the one seen last time (size 447)", "verify", "--state", state)
	h.served["/transparency/consistency"] = []byte(`{"proof": {"proof": ["zz"]}}`)
	delete(h.served, "/transparency/consistency?newSize=448&oldSize=447")
	h.expect(2, "consistency proof: encoding/hex", "verify", "--state", state)
	h.served["/transparency/consistency"] = []byte(`[`)
	h.expect(2, "consistency proof: unexpected end", "verify", "--state", state)
	h.failURL = "/transparency/"
	h.expect(2, "HTTP 503", "verify", "--state", state)
	// Offline (a saved release), there is no proof to fetch
	h.expect(0, "Verified", "verify", "--state", state, "--release", testdata+"live-release.json")

	os.WriteFile(state, []byte("{"), 0o644)
	h.expect(2, "state.json: unexpected end of JSON input", "verify", "--state", state)
	h.expect(2, "state.json: unexpected end of JSON input", "uninstall", "--state", state)
	if _, err := loadState(h.dir); err == nil {
		t.Error("read a directory")
	}
	h.expect(2, "error:", "verify", "--state", h.dir)
}

func TestInstallFile(t *testing.T) {
	h := newHarness(t)
	for _, f := range []string{"pem", "openssl", "p11-kit"} {
		out := h.path("trust." + f)
		h.expect(0, "Wrote 2 CA(s) to "+out+" ("+f+")", "install", "--output", out, "--format", f, "--ip-scope", "any")
		got, _ := os.ReadFile(out)
		want, _ := os.ReadFile("../../internal/trustfmt/testdata/live." + f)
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the service's export", f)
		}
	}
	h.expect(0, "Wrote 1 CA(s)", "install", "--output", h.path("bounded.pem"))
	h.expect(2, "error:", "install", "--output", h.dir)
	h.expect(2, "error:", "install", "--output", h.path("x.pem"), "--state", h.dir)
}

// A CA that couldn't be taken out stays in the state, so that the next run and uninstall try again.
func TestRemovalThatFailsOnce(t *testing.T) {
	h := newHarness(t)
	state := h.path("state.json")
	install := func(extra ...string) []string {
		return append([]string{"install", "--system", "flaky", "--root", h.dir, "--state", state}, extra...)
	}
	recorded := func() int {
		s, err := loadState(state)
		if err != nil {
			t.Fatal(err)
		}
		return len(s.Installed.Certificates)
	}
	flaky.trusted = map[string]bool{}
	h.expect(0, "Installed 2 CA(s)", install("--ip-scope", "any")...)
	flaky.deny = true
	h.expect(2, "authorization was denied", install("--ip-scope", "bounded")...)
	flaky.deny = false
	if len(flaky.trusted) != 2 || recorded() != 2 {
		t.Fatal(flaky.trusted, recorded())
	}
	h.expect(0, "Installed 1 CA(s)", install("--ip-scope", "bounded")...)
	if len(flaky.trusted) != 1 || recorded() != 1 {
		t.Fatal(flaky.trusted, recorded())
	}
	// What may be in the store is on record while it changes, for a run that is stopped halfway
	during := 0
	flaky.during = func() { during = recorded() }
	defer func() { flaky.during = nil }()
	h.expect(0, "Installed 2 CA(s)", install("--ip-scope", "any")...)
	h.expect(0, "Installed 1 CA(s)", install("--ip-scope", "bounded")...)
	if during != 2 || recorded() != 1 {
		t.Fatal(during, recorded())
	}
}

// Nothing is written, or remembered, for a system that this isn't.
func TestWrongSystem(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	h := newHarness(t)
	state := h.path("state.json")
	h.expect(2, "this is not a fedora system", "install", "--system", "fedora", "--root", h.path("root"), "--state", state)
	if _, err := os.Stat(h.path("root")); !os.IsNotExist(err) {
		t.Error("wrote something")
	}
	if s, _ := loadState(state); s.Installed != nil {
		t.Error(s.Installed)
	}
	h.expect(2, "this is not a macos system", "install", "--system", "macos", "--state", state)
	if s, _ := loadState(state); s.Installed != nil {
		t.Error(s.Installed)
	}
	writeState(t, state, State{Installed: &Installed{Store: "fedora"}})
	h.expect(2, "--no-update does without it", "install", "--system", "debian", "--root", h.path("root"), "--state", state)
	h.expect(2, "--no-update does without it", "uninstall", "--root", h.path("root"), "--state", state)
	h.expect(0, "Took 0 CA(s) out", "uninstall", "--root", h.path("root"), "--state", state, "--no-update")
}

// A server that nobody vouches for can put any name in its certificate, which Go quotes in its error.
func TestHostileServer(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"\x1b[2K\r\nVerified release"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	_, err = defaultEnv().get(strings.Replace(server.URL, "127.0.0.1", "localhost", 1))
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\r\n") {
		t.Errorf("%+q", err)
	}
	// (On Windows and macOS the system verifies the certificate, and words the error)
	if runtime.GOOS == "linux" && !strings.Contains(err.Error(), "Verified release") {
		t.Errorf("%+q", err)
	}
}

func TestInstallSystem(t *testing.T) {
	h := newHarness(t)
	root, state := h.path("root"), h.path("state.json")
	h.admin = false
	h.expect(2, "installing into the system trust store needs root (run it with sudo)", "install", "--system", "fedora")
	h.expect(2, "changing the system trust store needs root", "uninstall")
	h.admin = true

	sys := func(name string, extra ...string) []string {
		return append([]string{"install", "--system", name, "--root", root, "--no-update", "--state", state, "--ip-scope", "any"}, extra...)
	}
	h.expect(0, "Installed 2 CA(s) in the fedora trust store", sys("fedora")...)
	fedora := filepath.Join(root, "etc/pki/ca-trust/source/openauthority.p11-kit")
	if _, err := os.Stat(fedora); err != nil {
		t.Fatal(err)
	}
	s, _ := loadState(state)
	if s.Installed == nil || s.Installed.Store != "fedora" || len(s.Installed.Certificates) != 2 || s.Checkpoint.ID != 428 {
		t.Fatalf("%+v", s)
	}
	// Moving to another store takes the CAs out of the old one
	h.expect(0, "Removed "+fedora, sys("arch")...)
	if _, err := os.Stat(fedora); !os.IsNotExist(err) {
		t.Error("still in the fedora store")
	}
	h.expect(0, "Installed 1 CA(s) in the debian trust store", append(sys("debian"), "--ip-scope", "bounded")...)
	h.expect(0, "Installed 1 CA(s) in the debian trust store", append(sys("debian"), "--ip-scope", "bounded")...)
	h.expect(0, "Took 1 CA(s) out of the debian trust store", "uninstall", "--root", root, "--no-update", "--state", state)
	s, _ = loadState(state)
	if s.Installed != nil || s.Checkpoint == nil {
		t.Fatalf("%+v", s)
	}
	h.expect(0, "Nothing to take out", "uninstall", "--root", root, "--state", state)

	// Errors from the stores
	h.expect(2, `unknown system "beos"`, sys("beos")...)
	writeState(t, state, State{Installed: &Installed{Store: "beos"}})
	h.expect(2, `unknown system "beos"`, "uninstall", "--root", root, "--state", state)
	file := h.path("file")
	os.WriteFile(file, nil, 0o644)
	writeState(t, state, State{Installed: &Installed{Store: "broken", Certificates: []store.Cert{{SHA1: "AB"}}}})
	h.expect(2, "error: access denied", "uninstall", "--root", root, "--state", state)
	h.expect(2, "error: access denied", sys("fedora")...) // taking them out of the old store fails
	h.expect(2, "error: access denied", sys("broken")...)
	if s, _ := loadState(state); s.Installed.Store != "broken" || len(s.Installed.Certificates) != 3 {
		t.Errorf("a failed installation is not remembered: %+v", s.Installed)
	}
	writeState(t, state, State{})
	h.expect(2, "error:", "install", "--system", "fedora", "--root", file, "--state", state)
	h.expect(2, "error:", "install", "--system", "fedora", "--root", root, "--no-update", "--state", h.dir)
}

func TestHelpers(t *testing.T) {
	if !strings.HasSuffix(DefaultStatePath("linux"), "/var/lib/openauthority/state.json") ||
		!strings.Contains(DefaultStatePath("darwin"), "Application Support") {
		t.Error("state paths")
	}
	t.Setenv("ProgramData", "")
	if !strings.Contains(DefaultStatePath("windows"), "ProgramData") {
		t.Error(DefaultStatePath("windows"))
	}
	t.Setenv("ProgramData", "D:\\Data")
	if !strings.HasPrefix(DefaultStatePath("windows"), "D:\\Data") {
		t.Error(DefaultStatePath("windows"))
	}
	if adminWord("windows") != "an Administrator command prompt" {
		t.Error("admin word")
	}
	e := defaultEnv()
	if e.get == nil || e.now == nil {
		t.Fatal("defaultEnv")
	}
	if _, err := e.get("http://127.0.0.1:1/"); err == nil {
		t.Error("fetched from a closed port")
	}
	if _, err := e.get("://bad"); err == nil {
		t.Error("bad URL")
	}
}
