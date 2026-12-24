# Vibe Shield Lite

Offline pre-deploy security scanner for vibe-coded web apps (Lovable, Bolt, Cursor, v0, Replit, Next.js, Supabase, Express, FastAPI).

Runs 100% locally with Python 3.8+ standard library only. Zero dependencies, zero network calls, zero source-code uploads.

> Technical pre-install check — not a substitute for a formal security audit.

## Quick Start

```bash
python3 scripts/vibeshield_lite.py /path/to/your-app
```

Generate a Markdown scorecard for pull requests:

```bash
python3 scripts/vibeshield_lite.py . --format md
```

Or install as an agent skill:

```bash
npx skills add NorthlineSystems/vibe-shield-lite
```

## What Vibe Shield Lite Checks

| Category | Rules | Examples |
|---|---|---|
| Secrets & Keys | `VS001`–`VS005` | Supabase `service_role` in client code, Stripe/AI/AWS keys, committed `.env`, `NEXT_PUBLIC_` / `VITE_` secret leaks |
| Supabase & Database | `VS101`–`VS103` | `CREATE TABLE` without RLS, `USING (true)` write policies, raw SQL string interpolation |
| API & Auth | `VS201`–`VS204` | Unauthenticated POST/PUT/DELETE routes, wildcard CORS + credentials, `dangerouslySetInnerHTML`, `eval`/shell execution |
| Deployment & Debug | `VS301`–`VS304` | `NODE_TLS_REJECT_UNAUTHORIZED=0`, `DEBUG=True`, production source maps, missing security headers |

## GitHub Action

```yaml
- uses: NorthlineSystems/vibe-shield-lite@v1.0.0
  with:
    path: "."
    format: "md"
```

## Need More Coverage?

**Vibe Shield Pro** (one-time purchase, offline CLI) adds:
- 40 rules (Stripe webhook signature verification, JWT `none`/weak secrets, Firebase rules, Next.js Server Actions auth, SSRF, open redirects, AI/LLM rate-limit & wallet-drain checks, client-trusted pricing/roles, Docker root checks)
- Auto-generated copy-paste Fix Prompts anchored to exact file and line numbers for Claude Code, Cursor, Lovable, and Bolt
- Self-contained HTML report with severity filtering and one-click prompt copy
- CI gate controls (`--fail-on`, `.vibeshieldignore`, and baseline diff mode)

**Get Pro:** [Payhip — €29](https://payhip.com/b/Rp0uo) · [Gumroad — €31](https://northlinesystems.gumroad.com/l/topoqv) · [Product page](https://northlinesystems.pages.dev/vibe-shield)

_Technical pre-install check — not a substitute for a formal security audit._

## License

MIT License — Northline Systems.
