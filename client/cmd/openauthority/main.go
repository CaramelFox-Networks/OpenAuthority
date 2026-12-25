// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command openauthority verifies an OpenAuthority trust store release against the keys it has
// pinned, and only then installs it: into the operating system's trust store (Linux, macOS,
// Windows), limited to each CA's trust purposes where the store can express that, or into a file.
//
// Nothing the server says is taken on trust: the release's own signatures, checkpoint,
// inclusion proofs and evidence decide (docs/PROTOCOL.md §11.1). See client/README.md.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/caramelfox-networks/openauthority/client/internal/dnssec"
	"github.com/caramelfox-networks/openauthority/client/internal/epochs"
	"github.com/caramelfox-networks/openauthority/client/internal/release"
	"github.com/caramelfox-networks/openauthority/client/internal/store"
	"github.com/caramelfox-networks/openauthority/client/internal/trustfmt"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// DefaultAPI is the production log.
const DefaultAPI = "https://openauthority.dev/api"

func main() {
	os.Exit(run(os.Args[1:], defaultEnv()))
}

// env is what the program needs from outside, so tests can replace it.
type env struct {
	get      func(url string) ([]byte, error)
	now      func() time.Time
	out      io.Writer
	err      io.Writer
	goos     string
	isAdmin  func() bool
	newStore func(name string, o store.Options) (store.Store, error)
	anchors  []dnssec.Anchor
}

func defaultEnv() env {
	client := &http.Client{Timeout: 30 * time.Second}
	return env{
		get: func(u string) ([]byte, error) {
			req, err := http.NewRequest(http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("User-Agent", "openauthority-client/"+version)
			resp, err := client.Do(req)
			if err != nil {
				// It can quote what the other side sent: the names in a certificate that nobody vouches for, say
				return nil, errors.New(release.Printable(err.Error()))
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			if err != nil {
				return nil, errors.New(release.Printable(err.Error()))
			}
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
			}
			return body, nil
		},
		now: time.Now, out: os.Stdout, err: os.Stderr, goos: runtime.GOOS,
		isAdmin: isAdmin, newStore: store.New, anchors: dnssec.RootAnchors,
	}
}

// DefaultStatePath is where the state file lives, by operating system.
func DefaultStatePath(goos string) string {
	switch goos {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "OpenAuthority", "state.json")
	case "darwin":
		return "/Library/Application Support/OpenAuthority/state.json"
	}
	return "/var/lib/openauthority/state.json"
}

// State is what the client remembers between runs.
type State struct {
	// The checkpoint of the release verified last, so the log can't go back
	Checkpoint *release.StateCheckpoint `json:"checkpoint,omitempty"`
	// What this client put in the system trust store, so it can take it out again
	Installed *Installed `json:"installed,omitempty"`
}

// Installed records an installation in a system trust store.
type Installed struct {
	Store        string       `json:"store"`
	Certificates []store.Cert `json:"certificates"`
}

const usage = `Usage:
  openauthority verify    [options]   verify the current release
  openauthority install   [options]   verify it, then install it in this system's trust store
  openauthority install --output FILE --format pem|openssl|p11-kit [options]
                                      verify it, then write it to a file
  openauthority uninstall [options]   take out what install put in the system's trust store
  openauthority version

Run "openauthority <command> -h" for a command's options.
Exit status: 0 verified (and installed); 1 the release does not verify; 2 any other error.
`

type options struct {
	api, releaseFile, epochsFile, statePath, saveRelease string
	maxAge                                               float64
	dnssec, ipScope, purpose                             string
	system, output, format, root                         string
	noUpdate                                             bool
}

func (o *options) stateFlag(fs *flag.FlagSet, def string) {
	help := "remember the checkpoint here, and refuse a log that went back"
	if def != "" {
		help = "the state file: the last checkpoint, and what was installed"
	}
	fs.StringVar(&o.statePath, "state", def, help)
}

func flags(name string, e env, o *options) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.err)
	if name == "uninstall" {
		o.stateFlag(fs, DefaultStatePath(e.goos))
		fs.BoolVar(&o.noUpdate, "no-update", false, "Linux: don't run the system's trust store update")
		fs.StringVar(&o.root, "root", "/", "Linux: the filesystem root")
		return fs
	}
	fs.StringVar(&o.api, "api", DefaultAPI, "the log's API")
	fs.StringVar(&o.releaseFile, "release", "", "verify this saved release (/api/export?format=json) instead of fetching one")
	fs.StringVar(&o.epochsFile, "epochs", "", "pinned keys and key transition (known-epochs.json); default: the copy built in")
	fs.Float64Var(&o.maxAge, "max-age-hours", 48, "refuse a release whose checkpoint is older")
	fs.StringVar(&o.saveRelease, "save-release", "", "keep a copy of the verified release here")
	fs.StringVar(&o.dnssec, "dnssec", "any", "any, or proven: only CAs whose every domain is DNSSEC-proven, each validated here from its evidence")
	if name == "verify" {
		o.stateFlag(fs, "")
		return fs
	}
	o.stateFlag(fs, "")
	fs.StringVar(&o.ipScope, "ip-scope", "bounded", "bounded: only CAs whose name constraints limit IP addresses; or any")
	fs.StringVar(&o.purpose, "purpose", "any", "any, or email: only CAs trusted for S/MIME")
	fs.StringVar(&o.system, "system", "auto", "the trust store: auto, or one of "+strings.Join(store.Names, ", "))
	fs.StringVar(&o.output, "output", "", "write the trust store to this file instead")
	fs.StringVar(&o.format, "format", "pem", "with --output: "+strings.Join(trustfmt.Formats, ", "))
	fs.StringVar(&o.root, "root", "/", "Linux: the filesystem root")
	fs.BoolVar(&o.noUpdate, "no-update", false, "Linux: don't run the system's trust store update")
	return fs
}

func oneOf(name, value string, allowed ...string) error {
	if !slices.Contains(allowed, value) {
		return fmt.Errorf("--%s must be one of %s", name, strings.Join(allowed, ", "))
	}
	return nil
}

func run(args []string, e env) int {
	say := func(format string, a ...any) { fmt.Fprintf(e.out, format+"\n", a...) }
	errorf := func(format string, a ...any) int {
		fmt.Fprintf(e.err, "error: "+format+"\n", a...)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprint(e.err, usage)
		return 2
	}
	cmd := args[0]
	switch cmd {
	case "version", "--version", "-version":
		say("openauthority %s (%s/%s)", version, e.goos, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(e.out, usage)
		return 0
	case "verify", "install", "uninstall":
	default:
		fmt.Fprintf(e.err, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	var o options
	fs := flags(cmd, e, &o)
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if cmd == "uninstall" {
		return uninstall(o, e, say, errorf)
	}
	for _, check := range []error{
		oneOf("dnssec", o.dnssec, "any", "proven"),
		oneOf("ip-scope", or(o.ipScope, "any"), "bounded", "any"),
		oneOf("purpose", or(o.purpose, "any"), "any", "email"),
		oneOf("format", or(o.format, "pem"), trustfmt.Formats...),
	} {
		if check != nil {
			return errorf("%v", check)
		}
	}
	system := cmd == "install" && o.output == ""
	if system {
		if o.statePath == "" {
			o.statePath = DefaultStatePath(e.goos)
		}
		if o.root == "/" && !e.isAdmin() {
			return errorf("installing into the system trust store needs %s", adminWord(e.goos))
		}
	}

	// Inputs: the pinned keys, the release, and what was seen last time
	pins := epochs.KnownEpochs
	if o.epochsFile != "" {
		var err error
		if pins, err = os.ReadFile(o.epochsFile); err != nil {
			return errorf("%v", err)
		}
	}
	ep, keys, err := release.ParseEpochs(pins)
	if err != nil {
		return errorf("%v", err)
	}
	api := strings.TrimRight(o.api, "/")
	var raw []byte
	if o.releaseFile != "" {
		raw, err = os.ReadFile(o.releaseFile)
	} else {
		raw, err = e.get(api + "/export?format=json")
	}
	if err != nil {
		return errorf("%v", err)
	}
	state, err := loadState(o.statePath)
	if err != nil {
		return errorf("%v", err)
	}

	failed := func(err error) int {
		fmt.Fprintf(e.out, "FAILED: the release does not verify: %v\n", err)
		return 1
	}
	rel, err := release.Parse(raw)
	if err != nil {
		return failed(err)
	}
	v, err := release.Verify(rel, ep, keys, e.now(), time.Duration(o.maxAge*float64(time.Hour)))
	if err != nil {
		return failed(err)
	}
	var consistency release.ConsistencyFunc
	if o.releaseFile == "" {
		consistency = func(a, b uint64) ([][]byte, error) {
			body, err := e.get(fmt.Sprintf("%s/transparency/consistency?%s", api, url.Values{
				"oldSize": {fmt.Sprint(a)}, "newSize": {fmt.Sprint(b)}}.Encode()))
			if err != nil {
				return nil, err
			}
			var resp struct{ Proof struct{ Proof []string } }
			if err := json.Unmarshal(body, &resp); err != nil {
				return nil, fmt.Errorf("consistency proof: %w", err)
			}
			return hexes(resp.Proof.Proof)
		}
	}
	why, err := release.HistoryProblem(state.Checkpoint, v.Checkpoint, consistency)
	if err != nil {
		return errorf("%v", err)
	}
	if why != "" {
		return failed(errors.New(why))
	}
	if o.dnssec == "proven" {
		var proven []release.Certificate
		for _, c := range v.Certificates {
			if c.DNSSEC.Status == "proven" {
				proven = append(proven, c)
			}
		}
		fetch := func(h string) ([]byte, error) { return e.get(api + "/evidence/" + h) }
		if problems := release.DNSSECProblems(proven, fetch, e.anchors); len(problems) > 0 {
			return failed(&release.Error{Problems: problems})
		}
	}

	cp := v.Checkpoint
	say("Verified release for checkpoint %d (tree size %d, %s): %d CA(s), release format %d",
		cp.ID, cp.TreeSize, cp.Timestamp, len(v.Certificates), rel.Manifest.ReleaseFormat)
	for _, w := range v.Warnings {
		say("warning: %s", w)
	}
	if o.saveRelease != "" {
		text, _ := json.MarshalIndent(rel.Raw(), "", "  ")
		if err := store.WriteAtomic(o.saveRelease, append(text, '\n'), 0o644); err != nil {
			return errorf("%v", err)
		}
	}

	chosen := v.Certificates
	if cmd == "install" {
		chosen = release.Select(v.Certificates, o.ipScope, o.dnssec, o.purpose)
		if o.output != "" {
			text, err := trustfmt.Build(o.format, chosen)
			if err == nil {
				err = store.WriteAtomic(o.output, []byte(text), 0o644)
			}
			if err != nil {
				return errorf("%v", err)
			}
			say("Wrote %d CA(s) to %s (%s)", len(chosen), o.output, o.format)
		} else if code := installSystem(o, e, &state, chosen, say, errorf); code != 0 {
			return code
		}
	}
	if len(chosen) == 0 {
		say("warning: no CA matched; the trust store is empty")
	}
	if o.statePath != "" {
		state.Checkpoint = release.Remember(cp)
		if err := saveState(o.statePath, state); err != nil {
			return errorf("%v", err)
		}
	}
	return 0
}

func installSystem(o options, e env, state *State, chosen []release.Certificate, say func(string, ...any), errorf func(string, ...any) int) int {
	opts := store.Options{Root: o.root, NoUpdate: o.noUpdate}
	s, err := e.newStore(o.system, opts)
	if err != nil {
		return errorf("%v", err)
	}
	if err := store.Ready(s); err != nil {
		return errorf("%v", err)
	}
	var previous []store.Cert
	if state.Installed != nil {
		if state.Installed.Store == s.Name() {
			previous = state.Installed.Certificates
		} else if old, err := e.newStore(state.Installed.Store, opts); err == nil {
			// Installed in another store last time: take it out of there
			if err := store.Ready(old); err != nil {
				return errorf("%v", err)
			}
			notes, err := old.Remove(state.Installed.Certificates)
			for _, n := range notes {
				say("%s", release.Printable(n))
			}
			if err != nil {
				return errorf("%v", err)
			}
		}
	}
	// What may be in the store is on record before the store changes: if this is stopped halfway, or fails, the next
	// run and uninstall still know what to take out
	installed := []store.Cert{}
	for _, c := range chosen {
		installed = append(installed, store.Record(c))
	}
	maybe := slices.Clone(installed)
	for _, p := range previous {
		if !slices.ContainsFunc(installed, func(c store.Cert) bool { return c.SHA256 == p.SHA256 }) {
			maybe = append(maybe, p)
		}
	}
	state.Installed = &Installed{Store: s.Name(), Certificates: maybe}
	if err := saveState(o.statePath, *state); err != nil {
		return errorf("%v", err)
	}
	notes, err := s.Install(chosen, previous)
	for _, n := range notes {
		say("%s", release.Printable(n))
	}
	if err != nil {
		return errorf("%v", err)
	}
	state.Installed.Certificates = installed
	if err := saveState(o.statePath, *state); err != nil {
		return errorf("%v", err)
	}
	say("Installed %d CA(s) in the %s trust store", len(chosen), s.Name())
	return 0
}

func uninstall(o options, e env, say func(string, ...any), errorf func(string, ...any) int) int {
	if o.root == "/" && !e.isAdmin() {
		return errorf("changing the system trust store needs %s", adminWord(e.goos))
	}
	state, err := loadState(o.statePath)
	if err != nil {
		return errorf("%v", err)
	}
	if state.Installed == nil {
		say("Nothing to take out: %s records no installation", o.statePath)
		return 0
	}
	s, err := e.newStore(state.Installed.Store, store.Options{Root: o.root, NoUpdate: o.noUpdate})
	if err != nil {
		return errorf("%v", err)
	}
	if err := store.Ready(s); err != nil {
		return errorf("%v", err)
	}
	notes, err := s.Remove(state.Installed.Certificates)
	for _, n := range notes {
		say("%s", release.Printable(n))
	}
	if err != nil {
		return errorf("%v", err)
	}
	say("Took %d CA(s) out of the %s trust store", len(state.Installed.Certificates), s.Name())
	state.Installed = nil
	if err := saveState(o.statePath, state); err != nil {
		return errorf("%v", err)
	}
	return 0
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func adminWord(goos string) string {
	if goos == "windows" {
		return "an Administrator command prompt"
	}
	return "root (run it with sudo)"
}

func hexes(hs []string) ([][]byte, error) {
	out := make([][]byte, len(hs))
	for i, h := range hs {
		b, err := decodeHex(h)
		if err != nil {
			return nil, fmt.Errorf("consistency proof: %w", err)
		}
		out[i] = b
	}
	return out, nil
}

func loadState(path string) (State, error) {
	var s State
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func saveState(path string, s State) error {
	text, _ := json.MarshalIndent(s, "", "  ")
	return store.WriteAtomic(path, append(text, '\n'), 0o644)
}

func decodeHex(h string) ([]byte, error) { return hex.DecodeString(h) }
