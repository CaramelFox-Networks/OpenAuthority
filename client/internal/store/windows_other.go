// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package store

import "errors"

func newWindows() (Store, error) {
	return nil, errors.New("the Windows certificate store can only be used on Windows")
}
