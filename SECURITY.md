# Security Policy

OpenAuthority is experimental software and has not undergone a formal security audit. The threat model, including
what the project does and doesn't defend against, is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting a vulnerability

Report security issues privately by email to **boothf@caramelfox.net**. Please don't open a public issue, pull request
or Discord thread for a vulnerability until it has been fixed or we have agreed on a disclosure date.

The same contact is published at <https://openauthority.dev/.well-known/security.txt> (RFC 9116).

A useful report says:

- what is affected: the Worker (API, log, releases), the monitor, the website, or the live instance;
- the version or commit, or the time you saw it on openauthority.dev;
- how to reproduce it, with requests, certificates or log entries where they help;
- what an attacker gains, for example a CA trusted for names it doesn't control, a log entry or checkpoint changed
  without the monitor noticing, a forged signature, or a release the log doesn't support.

## What happens next

We aim to acknowledge a report within 7 days, and to keep you informed while we work on it. We'll agree on a
disclosure date with you; by default it is when a fix is released, or 90 days after the report, whichever comes first.
Fixes are described in the [CHANGELOG](CHANGELOG.md), under "Security", and we credit the reporter there unless you
ask us not to.

If a vulnerability affects the integrity of the live log or trust store (for example a CA in a release that shouldn't
be), we may act on openauthority.dev before the fix is public.

## Scope

In scope:

- this repository: the Worker (`src/`), the monitor (`monitor/`), the schemas and the conformance vectors;
- the website, [CaramelFox-Networks/OpenAuthority-Web](https://github.com/CaramelFox-Networks/OpenAuthority-Web);
- the live instance: `openauthority.dev`, its API under `/api`, and the tlog mirror at `tlog.openauthority.dev`.

The [threat model](THREAT_MODEL.md) lists explicit non-goals (such as nation-state DNS interception or a fully
compromised hosting provider). A report that one of them applies is still welcome, but it is not a vulnerability in
the project's own terms. Reports about third-party services the project relies on (Cloudflare, Sigstore Rekor, the
RFC 3161 timestamp authority, the public DNS resolvers) belong with those services.

Only the latest release, and the code running on openauthority.dev, receive security fixes.

## Testing against openauthority.dev

Good-faith research is welcome. Please:

- **remember the log is permanent.** Everything an upload or re-enrollment records goes into an append-only public
  log anchored in Rekor, and can't be removed. Use the pre-check (`POST /api/precheck`), which stores nothing, or run
  the Worker locally (`npm run dev`, or the end-to-end harness in `e2e/`) wherever you can;
- only upload or re-enroll certificates for domains and IP ranges you control;
- stay within the rate limits, and don't degrade the service for others;
- don't access data that isn't public. Everything the API serves is public by design; the backups and the signing keys
  are not.

We won't pursue or support legal action against anyone who researches in good faith within these guidelines and
reports what they find to us privately.
