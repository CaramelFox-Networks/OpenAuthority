// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
	"github.com/caramelfox-networks/openauthority/client/internal/trustfmt"
)

type linuxSystem struct {
	p11kit bool     // a p11-kit trust source, which keeps the purposes; else a directory of .crt files
	path   string   // relative to the filesystem root
	update []string // the command that rebuilds the trust store
	marker string   // a directory only this kind of system has
}

// Where each kind of Linux system keeps its own trust anchors, and how it rebuilds its trust store.
var linuxSystems = map[string]linuxSystem{
	// Fedora, RHEL and their relatives
	"fedora": {true, "etc/pki/ca-trust/source/openauthority.p11-kit", []string{"update-ca-trust", "extract"}, "etc/pki/ca-trust/source"},
	"arch":   {true, "etc/ca-certificates/trust-source/openauthority.p11-kit", []string{"trust", "extract-compat"}, "etc/ca-certificates/trust-source"},
	// Debian, Ubuntu: update-ca-certificates trusts each certificate for everything
	"debian": {false, "usr/local/share/ca-certificates/openauthority", []string{"update-ca-certificates", "--fresh"}, "usr/local/share/ca-certificates"},
}

type linux struct {
	system linuxSystem
	name   string
	o      Options
}

func (l *linux) Name() string { return l.name }

func (l *linux) target() string {
	return filepath.Join(l.o.Root, filepath.FromSlash(l.system.path))
}

func (l *linux) update() error {
	if l.o.NoUpdate {
		return nil
	}
	return run(l.o.Run, l.system.update[0], l.system.update[1:]...)
}

// Ready says what this system lacks for a store, before anything is changed. Without the command that rebuilds a Linux
// trust store, nothing put there would take effect, and nothing taken out would be gone; without macOS's, nothing works.
func Ready(s Store) error {
	if m, ok := s.(*macOS); ok {
		if _, err := m.lookPath("security"); err != nil {
			return fmt.Errorf("this is not a macos system, or security is not on the PATH: %w", err)
		}
		return nil
	}
	l, ok := s.(*linux)
	if !ok || l.o.NoUpdate {
		return nil
	}
	if _, err := l.o.LookPath(l.system.update[0]); err != nil {
		return fmt.Errorf("this is not a %s system, or %s is not on the PATH: %w (--no-update does without it)", l.name, l.system.update[0], err)
	}
	return nil
}

func (l *linux) Install(certs []release.Certificate, _ []Cert) ([]string, error) {
	var notes []string
	if l.system.p11kit {
		text, err := trustfmt.P11Kit(certs)
		if err != nil {
			return nil, err
		}
		if err := WriteAtomic(l.target(), []byte(text), 0o644); err != nil {
			return nil, err
		}
	} else {
		// One <fingerprint>.crt per CA in a directory this client owns; CAs no longer selected are removed
		dir := l.target()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		want := fingerprints(certs)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if fp, ok := strings.CutSuffix(e.Name(), ".crt"); ok && !want[fp] {
				if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
					return nil, err
				}
				notes = append(notes, "Removed "+e.Name())
			}
		}
		for _, c := range certs {
			if err := WriteAtomic(filepath.Join(dir, c.FingerprintSHA256+".crt"), []byte(trustfmt.CertificatePEM(c)), 0o644); err != nil {
				return nil, err
			}
		}
		notes = append(notes, "warning: update-ca-certificates trusts each CA for every purpose, code signing included; "+
			"to restrict them, use --output with --format openssl or p11-kit for the programs that read those")
	}
	return notes, l.update()
}

func (l *linux) Remove(_ []Cert) ([]string, error) {
	err := os.RemoveAll(l.target())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return []string{"Removed " + l.target()}, l.update()
}
