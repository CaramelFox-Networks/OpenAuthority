// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
)

// SystemKeychain is where macOS keeps the certificates every user trusts.
const SystemKeychain = "/Library/Keychains/System.keychain"

// macOS installs into the System keychain with admin trust settings, through security(1). Each CA
// is trusted as a root only under the policies of its purposes: SSL (TLS servers and clients) and,
// if its name constraints allow it, S/MIME. Code signing and the other policies are not trusted.
type macOS struct {
	run      Runner
	keychain string
}

func (m *macOS) Name() string { return "macos" }

// ConfirmHelp explains why macOS refused, or never finished, a change to the admin trust settings.
const ConfirmHelp = "macOS asks an administrator to confirm every change to the system's trust settings, " +
	"even one made as root, and no one confirmed this one. Run the client in a logged-in session and confirm " +
	"the dialog. To install unattended, deploy the CAs in a configuration profile (write them with --output), " +
	"or allow trust setting changes without confirmation with " +
	"`sudo security authorizationdb write com.apple.trust-settings.admin allow`; see the client's README"

// needsConfirmation tells whether a trust settings change failed for want of an administrator's
// confirmation: it waited for a dialog no one answered, or there was no session to show one in.
func needsConfirmation(err error) bool {
	if errors.Is(err, ErrTimeout) {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "authorization") || strings.Contains(text, "user interaction")
}

// trust runs a security(1) command that changes the admin trust settings.
func (m *macOS) trust(args ...string) error {
	err := run(m.run, "security", args...)
	if err != nil && needsConfirmation(err) {
		return fmt.Errorf("%w\n%s", err, ConfirmHelp)
	}
	return err
}

// withFile runs f with the certificate's PEM in a temporary file, which security(1) reads.
func withFile(pem string, f func(path string) error) error {
	tmp, err := os.CreateTemp("", "openauthority-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(pem)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return f(tmp.Name())
}

// present lists the SHA-1 hashes of the certificates in the keychain.
func (m *macOS) present() (map[string]bool, error) {
	out, err := m.run("security", "find-certificate", "-a", "-Z", m.keychain)
	if err != nil {
		return nil, fmt.Errorf("security find-certificate: %w: %s", err, strings.TrimSpace(string(out)))
	}
	hashes := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if h, ok := strings.CutPrefix(strings.TrimSpace(line), "SHA-1 hash:"); ok {
			hashes[strings.ToLower(strings.TrimSpace(h))] = true
		}
	}
	return hashes, nil
}

func (m *macOS) remove(c Cert, present map[string]bool) error {
	return withFile(c.PEM, func(path string) error {
		// The admin trust settings first, then the certificate. The settings may be gone already,
		// which is fine, but if macOS won't let them be changed, stop: the certificate stays as it is.
		if err := m.trust("remove-trusted-cert", "-d", path); err != nil && needsConfirmation(err) {
			return err
		}
		if !present[strings.ToLower(c.SHA1)] {
			return nil
		}
		return run(m.run, "security", "delete-certificate", "-Z", strings.ToUpper(c.SHA1), m.keychain)
	})
}

func (m *macOS) removeAll(previous []Cert, keep map[string]bool) ([]string, error) {
	var notes []string
	present, err := m.present()
	if err != nil {
		return nil, err
	}
	for _, p := range previous {
		if keep[p.SHA256] {
			continue
		}
		if err := m.remove(p, present); err != nil {
			return notes, err
		}
		notes = append(notes, "Removed "+p.Subject)
	}
	return notes, nil
}

func (m *macOS) Install(certs []release.Certificate, previous []Cert) ([]string, error) {
	notes, err := m.removeAll(previous, fingerprints(certs))
	if err != nil {
		return notes, err
	}
	for _, c := range certs {
		args := []string{"add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl"}
		if slices.Contains(c.TrustPurposes, "emailProtection") {
			args = append(args, "-p", "smime")
		}
		err := withFile(Record(c).PEM, func(path string) error {
			return m.trust(append(args, "-k", m.keychain, path)...)
		})
		if err != nil {
			return notes, fmt.Errorf("CA %d: %w", c.CAID, err)
		}
	}
	return notes, nil
}

func (m *macOS) Remove(previous []Cert) ([]string, error) {
	return m.removeAll(previous, nil)
}
