// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package store installs verified CAs in an operating system's trust store, limited to their
// trust purposes where the store can express that, and takes out the ones it installed before
// that are no longer selected.
package store

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
)

// Cert is a CA this client installed, as the state file remembers it.
type Cert struct {
	SHA256  string `json:"fingerprint_sha256"`
	SHA1    string `json:"fingerprint_sha1"` // how macOS and Windows find a certificate
	Subject string `json:"subject"`
	PEM     string `json:"pem"`
}

// Record is what a store remembers about a certificate it installed.
func Record(c release.Certificate) Cert {
	h := sha1.Sum(c.DER) // #nosec G401 -- an identifier the OS stores use, not a security check
	return Cert{SHA256: c.FingerprintSHA256, SHA1: hex.EncodeToString(h[:]), Subject: c.Subject, PEM: strings.TrimSpace(c.PEM) + "\n"}
}

// Store is an operating system trust store.
type Store interface {
	// Name is the store's name (as --system takes it).
	Name() string
	// Install puts certs in the store, limited to their trust purposes, and takes out those of
	// previous that are not among them. It returns notes for the user.
	Install(certs []release.Certificate, previous []Cert) ([]string, error)
	// Remove takes out what Install put in.
	Remove(previous []Cert) ([]string, error)
}

// Runner runs a command, for the stores that use the system's own tools.
type Runner func(name string, args ...string) ([]byte, error)

// Exec runs a command and returns its combined output.
func Exec(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func run(r Runner, name string, args ...string) error {
	out, err := r(name, args...)
	if err != nil {
		text := strings.TrimSpace(string(out))
		if text != "" {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, text)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// Options configure the stores.
type Options struct {
	Root     string // the filesystem root (Linux), "/" by default
	NoUpdate bool   // don't run the system's trust store update (Linux)
	Run      Runner // how commands run (Exec by default)
}

// Names are the stores --system takes.
var Names = []string{"arch", "debian", "fedora", "macos", "windows"}

// New returns the named store; "auto" picks this system's.
func New(name string, o Options) (Store, error) {
	if o.Root == "" {
		o.Root = string(filepath.Separator)
	}
	if o.Run == nil {
		o.Run = Exec
	}
	if name == "auto" {
		var err error
		if name, err = Detect(runtime.GOOS, o.Root); err != nil {
			return nil, err
		}
	}
	switch name {
	case "fedora", "arch", "debian":
		return &linux{system: linuxSystems[name], name: name, o: o}, nil
	case "macos":
		return &macOS{run: o.Run, keychain: SystemKeychain}, nil
	case "windows":
		return newWindows()
	}
	return nil, fmt.Errorf("unknown system %q (use auto or one of %s)", name, strings.Join(Names, ", "))
}

// Detect names this system's store.
func Detect(goos, root string) (string, error) {
	switch goos {
	case "darwin":
		return "macos", nil
	case "windows":
		return "windows", nil
	case "linux":
		// The systems whose trust store keeps purposes first
		for _, n := range []string{"fedora", "arch", "debian"} {
			if info, err := os.Stat(filepath.Join(root, linuxSystems[n].marker)); err == nil && info.IsDir() {
				return n, nil
			}
		}
		return "", fmt.Errorf("can't tell how this Linux system keeps its trust store; " +
			"use --system fedora, arch or debian, or --output with --format")
	}
	return "", fmt.Errorf("no trust store support for %s; use --output with --format", goos)
}

func fingerprints(certs []release.Certificate) map[string]bool {
	out := map[string]bool{}
	for _, c := range certs {
		out[c.FingerprintSHA256] = true
	}
	return out
}

// WriteAtomic replaces path in one step, so a reader never sees half a file.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".openauthority-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
