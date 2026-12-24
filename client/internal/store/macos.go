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
	lookPath func(string) (string, error)
	keychain string
}

func (m *macOS) Name() string { return "macos" }

// ConfirmHelp explains why macOS refused, or never finished, a change to the admin trust settings:
// it wanted an administrator to confirm it, in a dialog no one answered.
const ConfirmHelp = "macOS wanted an administrator to confirm this change to the system's trust settings, " +
	"and no one did. Run the client in a logged-in session and confirm the dialog. To install unattended, deploy the CAs in a configuration profile (write them with --output), " +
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

// remove takes a CA out: it sets the admin trust setting to "unspecified" (neither trusted nor
// distrusted), then deletes the certificate, which takes that setting with it. Removing the trust
// setting directly would be simpler, but macOS asks an administrator to confirm removing the last
// admin trust setting, which an unattended run can't do; changing one needs no confirmation.
// add-trusted-cert puts the certificate in the keychain if it isn't there, so it is deleted after,
// either way.
func (m *macOS) remove(c Cert) error {
	return withFile(c.PEM, func(path string) error {
		if err := m.trust("add-trusted-cert", "-d", "-r", "unspecified", "-k", m.keychain, path); err != nil {
			return err
		}
		return run(m.run, "security", "delete-certificate", "-Z", strings.ToUpper(c.SHA1), m.keychain)
	})
}

// absent tells whether a CA is known not to be in the keychain.
func (m *macOS) absent(c Cert) bool {
	out, err := m.run("security", "find-certificate", "-a", "-Z", m.keychain)
	return err == nil && !strings.Contains(strings.ToUpper(string(out)), strings.ToUpper(c.SHA1))
}

// removeAll takes CAs out. One that can't be taken out doesn't keep the others in, unless macOS wants someone to
// confirm the change, which it would for each of them.
func (m *macOS) removeAll(previous []Cert, keep map[string]bool) (notes []string, errs []error) {
	for _, p := range previous {
		if keep[p.SHA256] {
			continue
		}
		// (Taking one out imports it first, which fails for one that macOS can't read and so never took)
		if err := m.remove(p); err != nil && (needsConfirmation(err) || !m.absent(p)) {
			errs = append(errs, err)
			if needsConfirmation(err) {
				break
			}
			continue
		}
		notes = append(notes, "Removed "+p.Subject)
	}
	return notes, errs
}

func (m *macOS) Install(certs []release.Certificate, previous []Cert) ([]string, error) {
	notes, errs := m.removeAll(previous, fingerprints(certs))
	for _, c := range certs {
		if len(errs) > 0 && needsConfirmation(errs[len(errs)-1]) {
			break
		}
		args := []string{"add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl"}
		if slices.Contains(c.TrustPurposes, "emailProtection") {
			args = append(args, "-p", "smime")
		}
		err := withFile(Record(c).PEM, func(path string) error {
			return m.trust(append(args, "-k", m.keychain, path)...)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("CA %d: %w", c.CAID, err))
		}
	}
	return notes, errors.Join(errs...)
}

func (m *macOS) Remove(previous []Cert) ([]string, error) {
	notes, errs := m.removeAll(previous, nil)
	return notes, errors.Join(errs...)
}
