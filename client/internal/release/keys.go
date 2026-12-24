// OpenAuthority
// Copyright (C) 2026 CaramelFox Networks LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package release

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/caramelfox-networks/openauthority/client/internal/jcs"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Epochs is known-epochs.json: the log's pinned keys and key transition (docs/LOG_KEYS.md).
type Epochs struct {
	LogPublicKey string `json:"log_public_key"`
	LogKeys      *struct {
		Ed25519 string `json:"ed25519"`
		MLDSA65 string `json:"ml-dsa-65"`
	} `json:"log_keys"`
	KeyTransition *Transition `json:"key_transition"`
}

// Transition is the pinned first hybrid-signed checkpoint.
type Transition struct {
	CheckpointID   int64  `json:"checkpoint_id"`
	CheckpointHash string `json:"checkpoint_hash"`
}

// Keys are the log's pinned public keys: P-256 signs up to the key transition, Ed25519 and
// ML-DSA-65 together from it on.
type Keys struct {
	P256    *ecdsa.PublicKey
	Ed25519 ed25519.PublicKey
	MLDSA   *mldsa65.PublicKey
}

// ParseEpochs reads known-epochs.json and its keys.
func ParseEpochs(data []byte) (*Epochs, *Keys, error) {
	var e Epochs
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, nil, fmt.Errorf("known-epochs.json: %w", err)
	}
	spki, err := base64.StdEncoding.DecodeString(e.LogPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("known-epochs.json: log_public_key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	p256, ok := pub.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return nil, nil, errors.New("known-epochs.json: log_public_key is not an ECDSA P-256 key")
	}
	keys := &Keys{P256: p256}
	if e.LogKeys != nil {
		ed, err1 := base64.StdEncoding.DecodeString(e.LogKeys.Ed25519)
		ml, err2 := base64.StdEncoding.DecodeString(e.LogKeys.MLDSA65)
		keys.MLDSA = new(mldsa65.PublicKey)
		if err1 != nil || err2 != nil || len(ed) != ed25519.PublicKeySize || keys.MLDSA.UnmarshalBinary(ml) != nil {
			return nil, nil, errors.New("known-epochs.json: log_keys are not an Ed25519 and an ML-DSA-65 key")
		}
		keys.Ed25519 = ed
	}
	return &e, keys, nil
}

// p256OK verifies a base64 IEEE P1363 (r || s) ECDSA P-256 SHA-256 signature.
func (k *Keys) p256OK(sig *string, msg []byte) bool {
	if sig == nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(*sig)
	if err != nil || len(raw) != 64 {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.Verify(k.P256, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}

// hybridProblem says why the Ed25519 and ML-DSA-65 signatures over msg don't both verify, or "".
// The signatures are an object, or (as the checkpoints API serves them) its JSON text.
func (k *Keys) hybridProblem(raw json.RawMessage, msg []byte) string {
	if k.Ed25519 == nil {
		return "known-epochs.json pins no hybrid keys"
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		raw = json.RawMessage(text)
	}
	var sigs struct {
		Ed25519 *string `json:"ed25519"`
		MLDSA65 *string `json:"ml-dsa-65"`
	}
	v, err := jcs.Decode(raw)
	if err != nil || jcs.Into(v, &sigs) != nil || sigs.Ed25519 == nil || sigs.MLDSA65 == nil {
		return "no Ed25519 and ML-DSA-65 signatures"
	}
	ed, err := base64.StdEncoding.DecodeString(*sigs.Ed25519)
	if err != nil || !ed25519.Verify(k.Ed25519, msg, ed) {
		return "the Ed25519 signature does not verify"
	}
	ml, err := base64.StdEncoding.DecodeString(*sigs.MLDSA65)
	if err != nil || !mldsa65.Verify(k.MLDSA, msg, nil, ml) {
		return "the ML-DSA-65 signature does not verify"
	}
	return ""
}
