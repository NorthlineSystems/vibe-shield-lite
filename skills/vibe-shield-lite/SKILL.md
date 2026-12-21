---
name: vibe-shield-lite
description: Run Vibe Shield Lite locally on a Lovable, Bolt, Cursor, v0, or Next.js/Supabase project before deploying to catch exposed secrets, missing Supabase RLS, unauthenticated API routes, and unsafe sinks.
---

# Vibe Shield Lite

Use this skill before deploying or sharing a vibe-coded web app to catch common high-severity security mistakes offline without uploading source code.

> Technical pre-install check — not a substitute for a formal security audit.

## Requirements

- Python 3.8+ (standard library only, offline, read-only, zero dependencies).

## Run

Scan the current project directory:

```bash
python3 <skill-dir>/scripts/vibeshield_lite.py .
```

Generate a shareable Markdown scorecard or JSON output:

```bash
python3 <skill-dir>/scripts/vibeshield_lite.py . --format md
python3 <skill-dir>/scripts/vibeshield_lite.py . --format json
```

> `<skill-dir>` is the directory containing this `SKILL.md` (for example `.claude/skills/vibe-shield-lite` after `npx skills add NorthlineSystems/vibe-shield-lite`). The script is bundled in `<skill-dir>/scripts/`, so no separate clone is needed.

## Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Pass — no CRITICAL or HIGH findings |
| `1` | Action required — one or more CRITICAL or HIGH findings detected |
| `2` | Usage or path error |

## What Lite Checks

1. **Secrets & Keys (`VS001`–`VS005`):** Supabase `service_role` in client code, hardcoded Stripe/OpenAI/Anthropic/AWS/private keys, committed `.env` files, and secrets exposed via `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_`.
2. **Supabase & DB Exposure (`VS101`–`VS103`):** SQL tables without `ENABLE ROW LEVEL SECURITY`, overly permissive `USING (true)` / `WITH CHECK (true)` write policies, and raw SQL string interpolation.
3. **API & Auth Gaps (`VS201`–`VS204`):** Unauthenticated mutating API routes (Next.js App/Pages Router, Express, FastAPI), wildcard CORS with credentials, dynamic `dangerouslySetInnerHTML`, and `eval`/shell execution sinks.
4. **Deployment & Debug Leaks (`VS301`–`VS304`):** `NODE_TLS_REJECT_UNAUTHORIZED=0`, hardcoded `DEBUG=True`, production source maps enabled, and missing security headers.
