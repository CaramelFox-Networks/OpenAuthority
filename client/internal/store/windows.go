// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build windows

package store

import (
	"encoding/hex"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/caramelfox-networks/openauthority/client/internal/release"
	"github.com/caramelfox-networks/openauthority/client/internal/trustfmt"
)

// The local machine's Trusted Root Certification Authorities store, through CryptoAPI. Each CA
// carries an Enhanced Key Usage property with its purposes, which Windows intersects with what a
// chain to it may be used for: code signing (and S/MIME, unless its name constraints allow it)
// is never trusted. Its friendly name marks it as installed by OpenAuthority.
var (
	crypt32         = windows.NewLazySystemDLL("crypt32.dll")
	procSetProperty = crypt32.NewProc("CertSetCertificateContextProperty")
	procGetProperty = crypt32.NewProc("CertGetCertificateContextProperty")
)

const (
	certEnhKeyUsagePropID  = 9
	certFriendlyNamePropID = 11
	encoding               = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
)

type windowsStore struct{ name string }

func newWindows() (Store, error) { return &windowsStore{name: "ROOT"}, nil }

func (w *windowsStore) Name() string { return "windows" }

func (w *windowsStore) open() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(w.name)
	if err != nil {
		return 0, err
	}
	h, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return 0, fmt.Errorf("opening the local machine's %s certificate store (run as Administrator): %w", w.name, err)
	}
	return h, nil
}

func setProperty(ctx *windows.CertContext, id uint32, data []byte) error {
	blob := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	if r, _, err := procSetProperty.Call(uintptr(unsafe.Pointer(ctx)), uintptr(id), 0, uintptr(unsafe.Pointer(&blob))); r == 0 {
		return err
	}
	return nil
}

func getProperty(ctx *windows.CertContext, id uint32) []byte {
	var size uint32
	if r, _, _ := procGetProperty.Call(uintptr(unsafe.Pointer(ctx)), uintptr(id), 0, uintptr(unsafe.Pointer(&size))); r == 0 || size == 0 {
		return nil
	}
	buf := make([]byte, size)
	if r, _, _ := procGetProperty.Call(uintptr(unsafe.Pointer(ctx)), uintptr(id), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil
	}
	return buf[:size]
}

func utf16Bytes(s string) []byte {
	u, _ := windows.UTF16FromString(s) // with its terminating NUL
	out := make([]byte, 2*len(u))
	for i, c := range u {
		out[2*i], out[2*i+1] = byte(c), byte(c>>8)
	}
	return out
}

// find returns the certificate in the store with this SHA-1 hash, or nil.
func find(store windows.Handle, sha1hex string) *windows.CertContext {
	h, err := hex.DecodeString(sha1hex)
	if err != nil || len(h) != 20 {
		return nil
	}
	blob := windows.CryptHashBlob{Size: uint32(len(h)), Data: &h[0]}
	ctx, err := windows.CertFindCertificateInStore(store, encoding, 0, windows.CERT_FIND_SHA1_HASH, unsafe.Pointer(&blob), nil)
	if err != nil {
		return nil
	}
	return ctx
}

func (w *windowsStore) removeAll(store windows.Handle, previous []Cert, keep map[string]bool) ([]string, error) {
	var notes []string
	var errs []error
	for _, p := range previous {
		if keep[p.SHA256] {
			continue
		}
		if ctx := find(store, p.SHA1); ctx != nil {
			if err := windows.CertDeleteCertificateFromStore(ctx); err != nil { // frees ctx
				errs = append(errs, fmt.Errorf("removing %s: %w", p.Subject, err))
				continue
			}
		}
		notes = append(notes, "Removed "+p.Subject)
	}
	return notes, errors.Join(errs...)
}

func (w *windowsStore) Install(certs []release.Certificate, previous []Cert) ([]string, error) {
	store, err := w.open()
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	// One CA that can't be taken out, or put in, doesn't hold up the others
	notes, err := w.removeAll(store, previous, fingerprints(certs))
	errs := []error{err}
	for _, c := range certs {
		ctx, err := windows.CertCreateCertificateContext(encoding, &c.DER[0], uint32(len(c.DER)))
		if err != nil {
			errs = append(errs, fmt.Errorf("CA %d: %w", c.CAID, err))
			continue
		}
		err = setProperty(ctx, certEnhKeyUsagePropID, trustfmt.EKUSequence(c.TrustPurposes))
		if err == nil {
			err = setProperty(ctx, certFriendlyNamePropID, utf16Bytes("OpenAuthority: "+trustfmt.CN(c.Subject)))
		}
		if err == nil {
			err = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
		}
		windows.CertFreeCertificateContext(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("CA %d: %w", c.CAID, err))
		}
	}
	return notes, errors.Join(errs...)
}

func (w *windowsStore) Remove(previous []Cert) ([]string, error) {
	store, err := w.open()
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	return w.removeAll(store, previous, nil)
}

// installedUsage returns the Enhanced Key Usage property of an installed certificate (for tests).
func (w *windowsStore) installedUsage(sha1hex string) ([]byte, bool, error) {
	store, err := w.open()
	if err != nil {
		return nil, false, err
	}
	defer windows.CertCloseStore(store, 0)
	ctx := find(store, sha1hex)
	if ctx == nil {
		return nil, false, nil
	}
	defer windows.CertFreeCertificateContext(ctx)
	return getProperty(ctx, certEnhKeyUsagePropID), true, nil
}
