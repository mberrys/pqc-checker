<p align="center"><img src="docs/banner.svg" alt="pqc-checker: is your server ready for post-quantum crypto?" width="100%"></p>

# pqc-checker

A free web tool that grades a public domain's TLS, certificates and SSH for
post-quantum readiness, mapped to the NSA advisory *Immediate Actions to Push
Toward Post-Quantum* (PP-26-4956, Dec 2026) and CNSA 2.0. It's the "Phase 0"
lead magnet from the go/no-go doc: a free check plus a waitlist for the paid
multi-host inventory report.

## Purpose

This is a marketing lead-generation sample. It rides a current trending event,
the NSA's December 2026 post-quantum advisory and Executive Order 14412, by
offering a useful free check. Its main goal is to collect email addresses
through the waitlist form, so we can measure interest in a paid product before
building it. The waitlist copy on the page should always say plainly what people
are signing up for.

<p align="center"><img src="docs/how-it-works.svg" alt="How it works: enter a domain, about 30 handshakes, then a grade with fixes and a CBOM file" width="100%"></p>

## What it checks

- TLS versions (1.0 to 1.3), one handshake per version.
- TLS 1.3 key exchange groups, probed one at a time: X25519MLKEM768 (hybrid
  PQC), X25519, P-256, P-384, P-521.
- TLS 1.2 cipher suites accepted, flagging suites without forward secrecy and
  legacy ciphers.
- Every certificate in the chain: key type and size, signature algorithm, expiry,
  and whether the chain validates.
- SSH (optional, port 22 or 2222): reads the server's KEXINIT and looks for
  `mlkem768x25519-sha256` / `sntrup761x25519-sha512` and deprecated algorithms.

Scoring starts at 100 and subtracts penalties. Quantum-readiness gaps weigh
heavily (no TLS 1.3 -40, no hybrid PQC -25, legacy TLS -20, SSH without PQ kex
-15). CNSA-only items (P-256, X25519, RSA-2048) are warnings worth -3, so ordinary
commercial sites aren't failed for them. A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, else F.

Outputs: the web page, JSON at `/api/check?host=…`, and a CycloneDX 1.6 CBOM at
`/api/check?host=…&format=cbom`. Waitlist sign-ups are appended to
`LEADS_FILE` (JSON lines).

## Run locally

```bash
go run .                      # http://localhost:8080
# test against local servers on private addresses:
DEV_ALLOW_PRIVATE=1 go run .
```

Needs Go 1.24+ (for X25519MLKEM768 in crypto/tls).

## Safety

- Only resolves domain names (no raw IPs) and refuses private, loopback, CGNAT
  and other reserved addresses, so it can't be pointed at internal networks.
- TLS ports limited to 443, 8443, 465, 636, 993, 995; SSH to 22 and 2222.
- 10 requests per minute per client IP. Set `TRUST_PROXY=1` behind a proxy so
  the client IP comes from `X-Forwarded-For`.
- Never set `DEV_ALLOW_PRIVATE` in production.

## Deploy

The page and the API can live in different places. The live setup is:

- **Page** on GitHub Pages: `.github/workflows/pages.yml` publishes `web/` on
  every push to `main` that touches it. In the repo's Settings > Pages, Source
  must be **GitHub Actions** (with "Deploy from a branch" Pages shows this
  README instead of the checker).
- **API** on Render's free plan, from `render.yaml` (Docker). The page calls the
  URL in `<meta name="pqc-api">` in `web/index.html`; change it if Render gives
  the service a different address. The server only answers cross-origin calls
  from `ALLOWED_ORIGINS` (default `https://mberrys.github.io`).
- **Waitlist** in a Google Sheet through `WAITLIST_WEBHOOK`, because Render's free
  plan has no persistent disk. Setup: [docs/waitlist-sheet.md](docs/waitlist-sheet.md).

Render's free plan sleeps after 15 minutes idle. The page pings `/healthz` on
load to start waking it, and the first check after a quiet spell can take up
to a minute.

The checker needs outbound raw TCP to port 443 and 22, so the API must run on a
container host, not on Cloudflare Workers or Vercel functions (they can't read
TLS handshake details). Fly.io, Cloud Run, Railway or a small VPS also work
with the Dockerfile, and serve the page themselves if you open the API's own
URL. With a volume mounted at `/data`, `LEADS_FILE` alone is enough.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` / `ADDR` | `:8080` | Listen address (`PORT` wins when set) |
| `ALLOWED_ORIGINS` | `https://mberrys.github.io` | Comma-separated origins allowed to call `/api/` |
| `WAITLIST_WEBHOOK` | unset | URL each sign-up is POSTed to as JSON |
| `WAITLIST_WEBHOOK_TOKEN` | unset | Sent as `token` so the webhook can reject strangers |
| `LEADS_FILE` | `leads.jsonl` | Local JSON-lines copy of sign-ups |
| `TRUST_PROXY` | unset | `1` to take the client IP from `X-Forwarded-For` |

## Known limits

- One IP per domain (IPv4 preferred). Load-balanced hosts with mixed configs
  can give different answers on a re-run.
- Doesn't test SecP256r1MLKEM768 or SecP384r1MLKEM1024 yet; Go 1.24 doesn't
  implement them. Go 1.26 does, so add them to `probeGroups` after upgrading.
- About 30 handshakes per check, run one after another. Typical runs take 5 to
  20 seconds.
