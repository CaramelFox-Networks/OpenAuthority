# Runbooks

What to do when something goes wrong with openauthority.dev, step by step. Each runbook says when it applies, what
to do first, how to recover, how to check the result, and what to tell people.

| Runbook | Use it when |
|---|---|
| [Incident response](INCIDENT_RESPONSE.md) | Anything is broken or suspicious: start here. Severity, the first 15 minutes, communication, the post-incident review. |
| [Key compromise](KEY_COMPROMISE.md) | A signing key, seed, or the Cloudflare account may be in someone else's hands. |
| [Log reset](LOG_RESET.md) | The log can't be continued verifiably and has to start a new epoch. A last resort. |
| [Root KSK rollover](ROOT_KSK_ROLLOVER.md) | IANA rolls the DNS root key, or Sigstore rotates its trust root. Planned, but it breaks validation if missed. |

The design behind them is in [`THREAT_MODEL.md`](../../THREAT_MODEL.md), and the formats in
[`PROTOCOL.md`](../PROTOCOL.md).

## Common tools

These are used by more than one runbook. Commands run from a checkout of this repository, logged in with
`npx wrangler login` to the account that owns the Worker.

### Look

```bash
curl -s https://openauthority.dev/api/health | jq                       # each cron step: last run, last success, failures
curl -s -X POST https://openauthority.dev/api/transparency/verify | jq   # rows, tree and latest checkpoint agree
curl -s https://openauthority.dev/api/transparency/tree-head | jq        # latest checkpoint
npx wrangler tail openauthority-api --format pretty                      # live Worker logs
```

The last 7 days of the Worker's console output are kept in Workers Logs: Workers & Pages → `openauthority-api` →
Observability. An API 500's `errorId` and a failed queued check are found there. Request details are deliberately not
stored (`[observability]` in `wrangler.toml`).

```bash
cd monitor && python3 oa_monitor.py --state ~/.oa-monitor-state.json     # the full independent check
```

Keep the monitor's `--state` file. It holds the checkpoints the monitor saw before, which is how it detects a log that
was rewritten or restored too far back. Never delete it during an incident.

### Freeze

Stop the log from changing, while keeping it readable:

1. **Pause cron** (checkpoints, releases, scheduled checks, backups): Workers & Pages → `openauthority-api` →
   Settings → Trigger Events → disable all three cron triggers. Or remove `[triggers]` from `wrangler.toml` and
   `npx wrangler deploy`.
2. **Pause the check queue**, so checks already queued don't run:

   ```bash
   npx wrangler queues pause-delivery openauthority-verify
   ```

3. **Block uploads and re-enrollments**: in the `openauthority.dev` zone, Security → WAF → Custom rules → create a rule
   that blocks:

   ```
   (http.request.uri.path in {"/api/upload" "/api/reenroll" "/api/v2/upload" "/api/v2/reenroll"})
   ```

Unfreeze in reverse order: delete the WAF rule, `npx wrangler queues resume-delivery openauthority-verify`, then
re-enable the cron triggers. Each paused cron step catches up on its first run.

To take the Worker off the internet entirely (for example, if the Worker itself is the problem), remove its route
in Workers & Pages → `openauthority-api` → Settings → Domains & Routes. The website and the tlog mirror stay up.

### Roll back a deploy

```bash
npx wrangler deployments list
npx wrangler rollback <version-id> --message "Incident <date>: roll back <why>"
```

A rollback changes code only, not data. Schema changes made by a migration or by the Worker itself stay. Every
schema change is additive, so the previous version still runs.

### Restore data

[`BACKUPS.md`](../BACKUPS.md): D1 Time Travel for anything within 30 days, the daily R2 export beyond that. Never
restore the log to a point before the latest **published** checkpoint without saying so publicly: monitors will see
it as a rewrite, correctly.

### Tell people

- **Status**: a pinned GitHub issue titled `Incident <YYYY-MM-DD>: <one line>`, updated as things change. It is the
  canonical place.
- **Discord**: a post on the project's Discord, linking the issue.
- **Security reports**: reply to the reporter as `SECURITY.md` promises, before anything public.

Write what is known, what is not, what users should do (often nothing), and when the next update will be.
