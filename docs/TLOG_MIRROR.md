# The static tlog mirror

The log is also published as static files in the [C2SP tlog-tiles](https://c2sp.org/tlog-tiles) format, at
`https://tlog.openauthority.dev/`. Anything that reads tlog-tiles can follow the log from there without the API:
monitors, witnesses, archives. The files are also a public copy of the whole log that survives the API or the
database going away.

## Layout

| Path | Contents | Changes |
|---|---|---|
| `checkpoint` | The latest checkpoint, a [signed note](https://c2sp.org/signed-note) (below) | Every checkpoint (cached 10 s) |
| `tile/<L>/<N>` | 256 hashes (8,192 bytes): the level-0 tiles hold leaf hashes; each level-`L` hash is the root of a full level-`L-1` tile | Never |
| `tile/<L>/<N>.p/<W>` | A partial tile: the first `W` hashes of tile `N`, for a checkpoint that ended inside it | Never (one per width) |
| `tile/entries/<N>[.p/<W>]` | Entry bundles: each log entry's canonical JSON (RFC 8785, what its leaf hash covers), as a big-endian uint16 length and then the bytes | Never |
| `checkpoint.json` | The same checkpoint as the API's signed tree head (`/api/transparency/tree-head`), including `note` | Every checkpoint |
| `public-key.txt` | The note verifier key, then the key as base64 SPKI | Only with the key |

`<N>` is written in groups of three digits, all but the last with an `x`: tile 1234067 is `x001/x234/067`. Leaf
hashes are RFC 6962's `SHA-256(0x00 || entry)`, so the entries in `tile/entries/` hash to the level-0 tiles and the
tiles reproduce the checkpoint's root.

Every partial tile is kept, so every checkpoint the mirror has ever published stays verifiable.

## The checkpoint

```
tlog.openauthority.dev
1234
<base64 root hash>

— tlog.openauthority.dev <base64(key ID || signature)>
```

Before the key transition ([`LOG_KEYS.md`](LOG_KEYS.md)) the signature is ECDSA P-256 with the log's P-256 key
(signed-note type `0x02`): an ASN.1 DER signature over the SHA-256 of the three body lines, newlines included. The key
ID is the first four bytes of the SHA-256 of the key's DER SPKI, and the verifier key is
`tlog.openauthority.dev+<key ID hex>+<base64(0x02 || SPKI)>`.

From the key transition on, the signature is Ed25519 (type `0x01`) over the body lines, with key ID
`SHA-256(origin || "\n" || 0x01 || public key)[:4]` and verifier key
`tlog.openauthority.dev+<key ID hex>+<base64(0x01 || public key)>`. The transition checkpoint's note has both lines.
Signed notes have no ML-DSA type yet; the checkpoint's JSON carries the ML-DSA-65 signature. `/api/public-key`'s
`noteVerifierKey` and `public-key.txt` give the key that signs the mirror's current checkpoint.

The note commits to the same size and root as the checkpoint's JSON signature. It is signed when the checkpoint is
created, stored with it, and returned by the checkpoint API (`note`), so like every other signature over a tree head
it is on the public record; the checkpoint itself is anchored in Rekor and timestamped as before. A checkpoint from
before notes is given one the first time the mirror publishes it.

## How it is written

A cron step (`src/jobs/tlog-mirror.ts`) runs after each checkpoint. It writes the tiles and entry bundles the new
checkpoint adds, checking every entry against its stored leaf hash first, and only then replaces `checkpoint`, so the
checkpoint never names a tile that isn't there yet. A large backlog (more than 300 files) is spread over several runs,
with its progress in `mirror-progress.json`. A run that fails changes nothing the checkpoint points to and is redone
by the next.

## Verifying it

```bash
python3 monitor/oa_tiles.py --mirror https://tlog.openauthority.dev
```

checks the signature with the key pinned in `monitor/known-epochs.json` (the Ed25519 key in `log_keys` after the key
transition), reads every entry bundle and tile, and checks
that they agree with each other and reproduce the root (exit 0, 1 or 2 as the monitor). `oa_monitor.py --mirror
https://tlog.openauthority.dev` runs the same checks and also compares the mirror with the API: the same entries at the
same positions, and a checkpoint the API published. `conformance/tlog-tiles.json` holds a reference mirror that both
the Worker and the monitor are tested against byte for byte.

## Setting it up

```bash
npx wrangler r2 bucket create openauthority-tlog
npx wrangler r2 bucket domain add openauthority-tlog --domain tlog.openauthority.dev --zone-id <zone id> --min-tls 1.2
```

The bucket is public through the custom domain only (leave the `r2.dev` URL off). The domain must match
`TLOG_ORIGIN` in `wrangler.toml`: the origin is part of what is signed, so changing it later changes every
checkpoint's name. Cloudflare's cache serves the immutable tiles; `checkpoint` is cached for 10 seconds.
