#!/usr/bin/env python3
"""
Vibe Shield Lite — Offline Pre-Deploy Security Scanner for Vibe-Coded Apps.
Northline Systems (https://northlinesystems.pages.dev/)

Python 3.8+ standard library only. Zero network calls. Read-only.
Technical pre-install check — not a substitute for a formal security audit.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

VERSION = "1.0.0"
DISCLAIMER = "Technical pre-install check — not a substitute for a formal security audit."

SEVERITY_WEIGHTS = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
}

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".vercel",
    ".turbo",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    "target",
    "vendor",
}

TEXT_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".py", ".sql", ".json", ".yaml", ".yml", ".toml",
    ".env", ".local", ".production", ".development",
    ".html", ".vue", ".svelte", ".astro", ".prisma",
    ".rules", ".conf", ".ini", ".cfg", ".sh",
}

MAX_FILE_BYTES = 1_500_000

PLACEHOLDER_RE = re.compile(
    r"(your[_-]?|example|placeholder|changeme|replace[_-]?me|dummy|fake|test[_-]?key|xxxx|0000|12345|<[^>]+>)",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    title: str
    file: str
    line: int
    snippet: str
    why: str
    fix: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def is_env_example(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in ("example", "sample", "template", "dist", "schema"))


def is_client_path(rel_path: str, content: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    if '"use client"' in content[:300] or "'use client'" in content[:300]:
        return True
    if "/api/" in norm or norm.startswith("api/") or norm.endswith("route.ts") or norm.endswith("route.js"):
        return False
    if any(seg in norm for seg in ("components/", "src/pages/", "pages/", "src/app/", "app/", "public/", "frontend/", "client/")):
        return True
    return False


def is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    parts = norm.split("/")
    base = parts[-1]
    if any(p in ("__tests__", "tests", "test", "fixtures", "mocks", "__mocks__") for p in parts[:-1]):
        return True
    if ".test." in base or ".spec." in base or base.startswith("test_"):
        return True
    return False


def iter_target_files(root: Path, include_tests: bool = False) -> Iterable[Tuple[Path, str]]:
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if not include_tests and is_test_path(rel):
                continue
            low = fname.lower()
            ext = fpath.suffix.lower()
            is_env_file = low == ".env" or low.startswith(".env.")
            is_special = low in ("dockerfile", "vercel.json", "netlify.toml", "firestore.rules")
            if not (is_env_file or is_special or ext in TEXT_EXTENSIONS):
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield fpath, rel


def read_text_safe(path: Path) -> Optional[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def line_snippet(lines: Sequence[str], idx: int, redact: bool = False) -> str:
    raw = lines[idx].strip() if 0 <= idx < len(lines) else ""
    if redact:
        raw = re.sub(
            r"((?:sk_live_|sk_test_|rk_live_|sk-proj-|sk-ant-|AKIA|eyJ)[A-Za-z0-9_\-\.]{6})[A-Za-z0-9_\-\.]+",
            r"\1***REDACTED***",
            raw,
        )
    if len(raw) > 120:
        return raw[:117] + "..."
    return raw


def check_file(rel: str, content: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    norm = rel.replace("\\", "/")
    low_name = Path(norm).name.lower()
    ext = Path(norm).suffix.lower()
    client_ctx = is_client_path(norm, content)

    # --- VS004: Committed .env file with non-placeholder secrets ---
    if (low_name == ".env" or low_name.startswith(".env.")) and not is_env_example(low_name):
        secret_key_re = re.compile(
            r"^\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|DATABASE_URL|SUPABASE_SERVICE_ROLE)[A-Z0-9_]*)\s*=\s*['\"]?([^'\"\s#]{8,})",
            re.IGNORECASE,
        )
        for i, line in enumerate(lines):
            if line.strip().startswith("#"):
                continue
            m = secret_key_re.search(line)
            if m and not PLACEHOLDER_RE.search(m.group(2)):
                findings.append(Finding(
                    rule_id="VS004",
                    severity="HIGH",
                    category="SECRETS",
                    title="Committed .env file contains live-looking secret",
                    file=norm,
                    line=i + 1,
                    snippet=f"{m.group(1)}=***REDACTED***",
                    why="Committing .env files leaks production credentials into git history and build artifacts.",
                    fix="Add .env* to .gitignore, rotate the exposed credential, and keep only placeholder values in .env.example.",
                ))
                break

    if low_name == ".env" or low_name.startswith(".env."):
        return findings

    # --- Line-by-line secret & sink checks ---
    stripe_re = re.compile(r"\b(sk_live_|rk_live_|sk_test_)[A-Za-z0-9]{16,}\b")
    ai_cloud_re = re.compile(r"\b(sk-proj-[A-Za-z0-9_\-]{20,}|sk-ant-api03-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16})\b")
    priv_key_re = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
    public_secret_re = re.compile(
        r"\b(NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL|ADMIN_KEY)[A-Z0-9_]*\b"
    )
    service_role_ref_re = re.compile(r"\bSUPABASE_SERVICE_ROLE_KEY\b|\bservice_role\b")
    sql_interp_js_re = re.compile(
        r"(?:\.query|\$queryRawUnsafe|\$executeRawUnsafe|\.raw)\s*\(\s*\x60[^\x60]*\$\{[^}]+\}"
    )
    sql_interp_py_re = re.compile(
        r"\.execute\s*\(\s*f['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'\"]*\{[^}]+\}",
        re.IGNORECASE,
    )
    danger_html_re = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!['\"])")
    exec_sink_re = re.compile(
        r"\b(?:eval|execSync)\s*\([^)'\"]*[a-zA-Z_$]|\bnew\s+Function\s*\(|\bchild_process\.exec\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True"
    )
    tls_off_re = re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0['\"]?")
    debug_on_re = re.compile(r"(?:^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True)")
    sourcemap_on_re = re.compile(r"(?:productionBrowserSourceMaps\s*:\s*true|sourcemap\s*:\s*true)")

    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("//", "#", "*", "/*")):
            continue

        m = public_secret_re.search(line)
        if m:
            findings.append(Finding(
                rule_id="VS005",
                severity="CRITICAL",
                category="SECRETS",
                title=f"Secret exposed to browser via {m.group(1)} prefix",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i, redact=True),
                why="Variables prefixed with NEXT_PUBLIC_, VITE_, or REACT_APP_ are bundled into client JavaScript.",
                fix="Remove the public prefix and read this credential only in server-side routes or edge functions.",
            ))

        if client_ctx and service_role_ref_re.search(line) and not public_secret_re.search(line):
            findings.append(Finding(
                rule_id="VS001",
                severity="CRITICAL",
                category="SECRETS",
                title="Supabase service_role key referenced in client-side code",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i, redact=True),
                why="The service_role key bypasses all Row Level Security policies and grants full database admin access.",
                fix="Use the anon key in client code with strict RLS policies, and move service_role calls to server routes.",
            ))

        m = stripe_re.search(line)
        if m and not PLACEHOLDER_RE.search(line):
            findings.append(Finding(
                rule_id="VS002",
                severity="CRITICAL",
                category="SECRETS",
                title="Hardcoded Stripe secret key in source code",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i, redact=True),
                why="Exposed Stripe secret keys allow attackers to issue refunds, read customer data, or alter billing.",
                fix="Move the key to a server-only environment variable (process.env.STRIPE_SECRET_KEY) and roll the key in Stripe.",
            ))

        m = ai_cloud_re.search(line) or priv_key_re.search(line)
        if m and not PLACEHOLDER_RE.search(line):
            findings.append(Finding(
                rule_id="VS003",
                severity="CRITICAL",
                category="SECRETS",
                title="Hardcoded AI/cloud secret key or private key",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i, redact=True),
                why="Hardcoded provider keys lead to immediate API quota theft, cloud takeover, and unexpected bills.",
                fix="Revoke and rotate the key, then load it exclusively from server-side environment variables.",
            ))

        if sql_interp_js_re.search(line) or sql_interp_py_re.search(line):
            findings.append(Finding(
                rule_id="VS103",
                severity="HIGH",
                category="DATABASE",
                title="Raw SQL string interpolation (SQL injection risk)",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="Interpolating variables directly into SQL strings allows attackers to alter query logic or dump tables.",
                fix="Use parameterized queries ($1, $2 or %s placeholders) or typed ORM/query-builder methods.",
            ))

        if danger_html_re.search(line):
            findings.append(Finding(
                rule_id="VS203",
                severity="HIGH",
                category="API_AUTH",
                title="Dynamic dangerouslySetInnerHTML sink (XSS risk)",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="Rendering unsanitized HTML lets attackers execute arbitrary JavaScript in user sessions.",
                fix="Render plain React text nodes or sanitize HTML explicitly with DOMPurify before passing to __html.",
            ))

        if exec_sink_re.search(line):
            findings.append(Finding(
                rule_id="VS204",
                severity="CRITICAL",
                category="API_AUTH",
                title="Dynamic code or shell execution sink",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="eval(), new Function(), or shell=True command execution with user input leads to Remote Code Execution.",
                fix="Replace eval/shell calls with safe parsers or parameterized subprocess argument lists (shell=False).",
            ))

        if tls_off_re.search(line):
            findings.append(Finding(
                rule_id="VS301",
                severity="MEDIUM",
                category="DEPLOY",
                title="TLS certificate verification disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="Disabling TLS validation exposes outbound API and database traffic to man-in-the-middle interception.",
                fix="Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure trusted CA certificates instead.",
            ))

        if debug_on_re.search(line):
            findings.append(Finding(
                rule_id="VS302",
                severity="MEDIUM",
                category="DEPLOY",
                title="Debug mode hardcoded to True",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="Production debug mode leaks stack traces, internal paths, and environment details to users.",
                fix="Read DEBUG from an environment variable defaulting to False.",
            ))

        if sourcemap_on_re.search(line) and ("next.config" in low_name or "vite.config" in low_name):
            findings.append(Finding(
                rule_id="VS303",
                severity="MEDIUM",
                category="DEPLOY",
                title="Production source maps enabled in bundler config",
                file=norm,
                line=i + 1,
                snippet=line_snippet(lines, i),
                why="Public source maps expose original source code, internal comments, and API structure to anyone.",
                fix="Set productionBrowserSourceMaps / sourcemap to false or upload maps privately to error tracking.",
            ))

    # --- File-level SQL / Supabase RLS checks ---
    if ext == ".sql":
        create_tables = list(re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([a-zA-Z0-9_]+)\"?",
            content,
            re.IGNORECASE,
        ))
        for m in create_tables:
            tbl = m.group(1)
            rls_pattern = re.compile(
                rf"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?\"?{re.escape(tbl)}\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
                re.IGNORECASE,
            )
            if not rls_pattern.search(content):
                line_no = content.count("\n", 0, m.start()) + 1
                findings.append(Finding(
                    rule_id="VS101",
                    severity="HIGH",
                    category="DATABASE",
                    title=f"Table '{tbl}' created without Row Level Security (RLS)",
                    file=norm,
                    line=line_no,
                    snippet=line_snippet(lines, line_no - 1),
                    why="In Supabase, any public table without RLS enabled is readable and writable via the public anon key.",
                    fix=f"Add ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY; and explicit user-scoped policies.",
                ))

        permissive_rls = re.finditer(
            r"CREATE\s+POLICY\s+[^;]*?\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b[^;]*?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)",
            content,
            re.IGNORECASE | re.DOTALL,
        )
        for m in permissive_rls:
            line_no = content.count("\n", 0, m.start()) + 1
            findings.append(Finding(
                rule_id="VS102",
                severity="CRITICAL",
                category="DATABASE",
                title="Overly permissive Supabase RLS write/all policy (true)",
                file=norm,
                line=line_no,
                snippet=line_snippet(lines, line_no - 1),
                why="A policy with USING (true) or WITH CHECK (true) on writes lets any anonymous client modify or delete rows.",
                fix="Scope the policy to the authenticated owner, e.g. USING (auth.uid() = user_id).",
            ))

    # --- File-level API Auth & CORS checks ---
    if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".py"):
        has_wildcard_cors = bool(re.search(
            r"(?:Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]|origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])",
            content,
        ))
        has_creds_cors = bool(re.search(
            r"(?:Access-Control-Allow-Credentials['\"]?\s*[:,]\s*['\"]?true|credentials\s*:\s*true|allow_credentials\s*=\s*True)",
            content,
            re.IGNORECASE,
        ))
        if has_wildcard_cors and has_creds_cors:
            m = re.search(r"Access-Control-Allow-Origin|allow_origins|origin\s*:", content)
            line_no = content.count("\n", 0, m.start()) + 1 if m else 1
            findings.append(Finding(
                rule_id="VS202",
                severity="HIGH",
                category="API_AUTH",
                title="Wildcard CORS (*) combined with credentials enabled",
                file=norm,
                line=line_no,
                snippet=line_snippet(lines, line_no - 1),
                why="Permissive CORS with credentials allows malicious origins to make authenticated cross-site requests.",
                fix="Replace * with an explicit allowlist of trusted frontend origins.",
            ))

        is_api_route = (
            "/api/" in norm
            or norm.startswith("api/")
            or low_name in ("route.ts", "route.js")
            or bool(re.search(r"@(?:app|router)\.(?:post|put|delete|patch)\s*\(", content))
            or bool(re.search(r"\b(?:app|router)\.(?:post|put|delete|patch)\s*\(", content))
        )
        if is_api_route:
            mut_match = re.search(
                r"export\s+async\s+function\s+(?:POST|PUT|DELETE|PATCH)\b|@(?:app|router)\.(?:post|put|delete|patch)\s*\(|\b(?:app|router)\.(?:post|put|delete|patch)\s*\(",
                content,
            )
            auth_evidence = re.search(
                r"\b(getUser|getSession|auth\(\)|getServerSession|currentUser|verifyIdToken|jwt\.verify|requireAuth|authenticate|Depends\s*\(|HTTPBearer|constructEvent|x-api-key|authorization)\b",
                content,
                re.IGNORECASE,
            )
            public_route = any(tok in norm.lower() for tok in ("/login", "/signup", "/register", "/health", "/auth/"))
            if mut_match and not auth_evidence and not public_route:
                line_no = content.count("\n", 0, mut_match.start()) + 1
                findings.append(Finding(
                    rule_id="VS201",
                    severity="HIGH",
                    category="API_AUTH",
                    title="Mutating API route lacks visible authentication check",
                    file=norm,
                    line=line_no,
                    snippet=line_snippet(lines, line_no - 1),
                    why="Unauthenticated POST/PUT/DELETE routes allow anyone on the internet to mutate data or trigger paid actions.",
                    fix="Verify the user session/JWT at the top of the handler (e.g. supabase.auth.getUser() or getServerSession()) and return 401 if missing.",
                ))

    # --- VS304: Missing security headers in next.config.* / vercel.json ---
    if low_name.startswith("next.config.") or low_name == "vercel.json":
        has_headers = bool(re.search(r"Content-Security-Policy|X-Frame-Options|X-Content-Type-Options", content, re.IGNORECASE))
        if not has_headers:
            findings.append(Finding(
                rule_id="VS304",
                severity="LOW",
                category="DEPLOY",
                title=f"No security headers configured in {low_name}",
                file=norm,
                line=1,
                snippet=line_snippet(lines, 0),
                why="Missing X-Frame-Options, X-Content-Type-Options, and CSP headers increase clickjacking and MIME-sniffing risk.",
                fix="Add standard security headers in next.config.* headers() or vercel.json.",
            ))

    return findings


def compute_score(findings: Sequence[Finding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def scan_path(root: Path, include_tests: bool = False) -> Tuple[List[Finding], int]:
    all_findings: List[Finding] = []
    files_scanned = 0
    for fpath, rel in iter_target_files(root, include_tests=include_tests):
        text = read_text_safe(fpath)
        if text is None:
            continue
        files_scanned += 1
        all_findings.extend(check_file(rel, text))
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line, f.rule_id))
    return all_findings, files_scanned


def render_terminal_box(target: str, score: int, grade: str, findings: Sequence[Finding], files_scanned: int) -> str:
    counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    bar_filled = int(round(score / 5))
    bar = "#" * bar_filled + "-" * (20 - bar_filled)
    verdict = "PASS" if counts["CRITICAL"] == 0 and counts["HIGH"] == 0 else "ACTION REQUIRED"

    summary_line = (
        f"| Files  : {files_scanned:<5} Findings: {len(findings):<3} "
        f"(CRIT:{counts['CRITICAL']} HIGH:{counts['HIGH']} MED:{counts['MEDIUM']} LOW:{counts['LOW']})"
    )
    lines = [
        "+" + "-" * 72 + "+",
        f"| VIBE SHIELD LITE v{VERSION}  |  Northline Systems".ljust(73) + "|",
        "+" + "-" * 72 + "+",
        f"| Target : {target[:57]}".ljust(73) + "|",
        f"| Score  : {score:>3}/100  [{bar}]  Grade {grade}  ({verdict})".ljust(73) + "|",
        summary_line.ljust(73) + "|",
        "+" + "-" * 72 + "+",
    ]
    if not findings:
        lines.append("| No issues detected by Lite ruleset.".ljust(73) + "|")
        lines.append("+" + "-" * 72 + "+")
    else:
        for idx, f in enumerate(findings, 1):
            lines.append("")
            lines.append(f"[{idx}] {f.severity:<8} {f.rule_id} ({f.category}) — {f.title}")
            lines.append(f"    Location : {f.file}:{f.line}")
            if f.snippet:
                lines.append(f"    Evidence : {f.snippet}")
            lines.append(f"    Why      : {f.why}")
            lines.append(f"    Fix      : {f.fix}")
    lines.append("")
    lines.append(f"Note: {DISCLAIMER}")
    lines.append("Need 40 rules, HTML report & copy-paste Claude/Cursor Fix Prompts? Vibe Shield Pro.")
    return "\n".join(lines)


def render_markdown(target: str, score: int, grade: str, findings: Sequence[Finding], files_scanned: int) -> str:
    bt = chr(96)
    counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out = [
        "## Vibe Shield Lite — Security Scorecard",
        "",
        f"- **Target:** {bt}{target}{bt}",
        f"- **Vibe Security Score:** **{score}/100 (Grade {grade})**",
        f"- **Files scanned:** {files_scanned}",
        f"- **Findings:** {len(findings)} (Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']})",
        "",
    ]
    if not findings:
        out.append("No issues detected by the Lite ruleset.")
    else:
        out.append("| Severity | Rule | Location | Issue |")
        out.append("|---|---|---|---|")
        for f in findings:
            out.append(f"| **{f.severity}** | {bt}{f.rule_id}{bt} | {bt}{f.file}:{f.line}{bt} | {f.title} |")
        out.append("")
        out.append("### Remediation Summary")
        for f in findings:
            out.append(f"- **{bt}{f.rule_id}{bt} ({bt}{f.file}:{f.line}{bt}):** {f.fix}")
    out.append("")
    out.append(f"> {DISCLAIMER}")
    return "\n".join(out)


def render_json(target: str, score: int, grade: str, findings: Sequence[Finding], files_scanned: int) -> str:
    counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload = {
        "tool": "vibe-shield-lite",
        "version": VERSION,
        "vendor": "Northline Systems",
        "target": target,
        "score": score,
        "grade": grade,
        "files_scanned": files_scanned,
        "summary": counts,
        "findings": [f.to_dict() for f in findings],
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(payload, indent=2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vibeshield_lite.py",
        description="Vibe Shield Lite — Offline security scanner for vibe-coded apps (Lovable, Bolt, Cursor, v0, Replit).",
    )
    parser.add_argument("path", nargs="?", default=".", help="Project directory or file to scan (default: .)")
    parser.add_argument("--format", choices=("text", "md", "json"), default="text", help="Output format (default: text)")
    parser.add_argument("--include-tests", action="store_true", help="Include test/fixture directories in scan")
    parser.add_argument("--output", "-o", help="Write report to file instead of stdout")
    parser.add_argument("--version", action="version", version=f"vibe-shield-lite {VERSION}")
    args = parser.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Error: path does not exist: {args.path}", file=sys.stderr)
        return 2

    findings, files_scanned = scan_path(root, include_tests=args.include_tests)
    score, grade = compute_score(findings)
    target_label = root.name or str(root)

    if args.format == "json":
        report = render_json(target_label, score, grade, findings, files_scanned)
    elif args.format == "md":
        report = render_markdown(target_label, score, grade, findings, files_scanned)
    else:
        report = render_terminal_box(target_label, score, grade, findings, files_scanned)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    sys.exit(main())
