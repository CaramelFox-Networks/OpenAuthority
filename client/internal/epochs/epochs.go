// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package epochs holds the log's pinned keys and key transition, built into the client: a copy
// of monitor/known-epochs.json, which a test keeps identical to it.
package epochs

import _ "embed"

// KnownEpochs is known-epochs.json as built into this client.
//
//go:embed known-epochs.json
var KnownEpochs []byte
