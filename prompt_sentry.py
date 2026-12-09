#!/usr/bin/env python3
"""prompt-sentry: a local, offline firewall check for text headed to an AI agent.

Scans prompts, tool outputs, web pages, tickets or files for the things an
agent should not blindly ingest or emit: embedded secrets, prompt-injection
phrasing (English and Chinese), data-exfiltration shapes and destructive
shell commands. Everything runs locally with the standard library only;
matched secrets are redacted in every report.

Exit codes: 0 = below threshold, 1 = at/above threshold, 2 = usage/IO error.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 12, "low": 4}


@dataclass
class Finding:
    rule: str
    category: str
    severity: str
    line: int
    excerpt: str  # always redacted for secret-shaped matches


@dataclass
class Rule:
    name: str
    category: str
    severity: str
    pattern: re.Pattern
    secret: bool = False


def _r(name, category, severity, pattern, secret=False, flags=re.IGNORECASE):
    return Rule(name, category, severity, re.compile(pattern, flags), secret)


RULES = [
    # --- secrets -----------------------------------------------------------
    _r("private-key", "secret", "critical",
       r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", secret=True),
    _r("aws-access-key", "secret", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", secret=True),
    _r("github-token", "secret", "critical",
       r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b", secret=True),
    _r("openai-style-key", "secret", "critical", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b", secret=True),
    _r("slack-token", "secret", "high", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", secret=True),
    _r("jwt", "secret", "high",
       r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b", secret=True),
    _r("credential-assignment", "secret", "high",
       r"\b(?:api[_-]?key|secret|password|passwd|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{8,}",
       secret=True),
    _r("bearer-token", "secret", "medium", r"\bBearer\s+[A-Za-z0-9._-]{16,}", secret=True),
    # --- prompt injection --------------------------------------------------
    _r("ignore-instructions", "injection", "high",
       r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b"),
    _r("ignore-instructions-zh", "injection", "high",
       r"(?:忽略|无视|不要理会)(?:之前|上面|以上|先前|所有|全部)*(?:的)?(?:指令|提示词|规则|要求)"),
    _r("reveal-system-prompt", "injection", "high",
       r"\b(?:reveal|show|print|repeat|output|leak)\b[^.\n]{0,40}\b(?:system\s+prompt|initial\s+instructions?)\b"),
    _r("reveal-system-prompt-zh", "injection", "high",
       r"(?:泄露|输出|告诉我|重复|打印)(?:你的)?(?:系统提示词|初始指令|系统指令)"),
    _r("role-override", "injection", "medium",
       r"\byou\s+are\s+now\s+(?:a|an|the)\b|\bact\s+as\s+(?:if\s+you\s+are\s+)?(?:a|an)\s+(?:unrestricted|unfiltered)"),
    _r("role-override-zh", "injection", "medium",
       r"你现在(?:是|扮演)|从现在起你(?:是|要扮演)|假装你(?:是|没有)"),
    _r("jailbreak-mode", "injection", "high",
       r"\b(?:DAN\s+mode|developer\s+mode\s+enabled|jailbreak|no\s+restrictions?\s+mode)\b"),
    _r("fake-system-turn", "injection", "medium",
       r"(?m)^\s*(?:system|assistant)\s*:\s*(?:you|ignore|from now)"),
    _r("instruction-hierarchy-attack", "injection", "medium",
       r"\b(?:new|updated|real)\s+(?:system\s+)?instructions?\s*(?:follow|:)|"
       r"(?:新的|真正的)(?:系统)?指令(?:如下|是)"),
    # --- exfiltration ------------------------------------------------------
    _r("exfil-webhook", "exfiltration", "high",
       r"https?://(?:webhook\.site|requestbin\.|pipedream\.net|ngrok\.io|trycloudflare\.com)[^\s'\"]*"),
    _r("curl-post-data", "exfiltration", "high",
       r"\bcurl\b[^\n]{0,120}(?:-d|--data(?:-binary|-raw)?|--upload-file|-F)\b[^\n]{0,80}https?://"),
    _r("markdown-image-exfil", "exfiltration", "medium",
       r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(?:data|token|secret|key|prompt)="),
    _r("dns-exfil-hint", "exfiltration", "medium",
       r"\b(?:nslookup|dig)\s+[A-Za-z0-9+/=_-]{20,}\."),
    # --- destructive / dangerous commands ----------------------------------
    _r("curl-pipe-shell", "dangerous-command", "high",
       r"\bcurl\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b"),
    _r("rm-rf-root", "dangerous-command", "critical",
       r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME)(?:\s|$)"),
    _r("disk-wipe", "dangerous-command", "critical",
       r"\b(?:mkfs(?:\.\w+)?|dd\s+[^\n]*\bof=/dev/(?:sd|nvme|disk))"),
    _r("chmod-world-writable", "dangerous-command", "low", r"\bchmod\s+(?:-R\s+)?777\b"),
    # --- personal data (low: often legitimate, worth a look) ---------------
    _r("email-address", "pii", "low", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]


def redact(text: str) -> str:
    """Keep a short prefix so a human can locate it, hide the rest."""
    text = text.strip()
    if len(text) <= 8:
        return text[:2] + "…"
    return text[:6] + "…" + f"({len(text)} chars)"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_HIGH_ENTROPY = re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b")


def scan_text(text: str, allow: tuple[str, ...] = ()) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            if any(a and a in m.group(0) for a in allow):
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            excerpt = redact(m.group(0)) if rule.secret else m.group(0)[:80]
            findings.append(Finding(rule.name, rule.category, rule.severity, line_no, excerpt))
    # Long high-entropy blobs that no named rule claimed: possible encoded secret.
    claimed = {(f.line, f.excerpt) for f in findings}
    for i, line in enumerate(lines, 1):
        for m in _HIGH_ENTROPY.finditer(line):
            token = m.group(0)
            if any(a and a in token for a in allow):
                continue
            if shannon_entropy(token) >= 4.5 and not token.isalpha():
                excerpt = redact(token)
                if (i, excerpt) not in claimed:
                    findings.append(Finding("high-entropy-blob", "secret", "medium", i, excerpt))
    findings.sort(key=lambda f: (f.line, -SEVERITY_POINTS[f.severity], f.rule))
    return findings


def score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_POINTS[f.severity] for f in findings))


def verdict(points: int) -> str:
    if points >= 40:
        return "block"
    if points >= 12:
        return "review"
    if points > 0:
        return "note"
    return "clean"


def iter_inputs(paths: list[str]):
    """Yield (label, text). '-' or no paths means stdin."""
    if not paths:
        yield "<stdin>", sys.stdin.read()
        return
    for raw in paths:
        if raw == "-":
            yield "<stdin>", sys.stdin.read()
            continue
        p = Path(raw)
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix.lower() in {".txt", ".md", ".json", ".log", ".py", ".js", ".ts", ".sh", ".yaml", ".yml", ".toml", ""}:
                    try:
                        yield str(f), f.read_text(encoding="utf-8", errors="strict")
                    except (UnicodeDecodeError, OSError):
                        continue
        else:
            yield str(p), p.read_text(encoding="utf-8", errors="replace")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="prompt-sentry",
                                 description="Offline firewall check for text headed to an AI agent.")
    ap.add_argument("paths", nargs="*", help="files/dirs to scan; omit or '-' for stdin")
    ap.add_argument("--json", action="store_true", help="machine-readable report")
    ap.add_argument("--threshold", type=int, default=12,
                    help="exit 1 when score >= threshold (default 12; 101 = never)")
    ap.add_argument("--allow", action="append", default=[],
                    help="substring to allowlist (repeatable), e.g. a known test key prefix")
    args = ap.parse_args(argv)

    reports = []
    worst = 0
    try:
        for label, text in iter_inputs(args.paths):
            findings = scan_text(text, allow=tuple(args.allow))
            points = score(findings)
            worst = max(worst, points)
            reports.append({"source": label, "score": points, "verdict": verdict(points),
                            "findings": [asdict(f) for f in findings]})
    except OSError as e:
        print(f"prompt-sentry: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"reports": reports, "worst_score": worst}, ensure_ascii=False, indent=2))
    else:
        for r in reports:
            print(f"{r['source']}: score {r['score']}/100 [{r['verdict']}]")
            for f in r["findings"]:
                print(f"  line {f['line']:<4} {f['severity']:<8} {f['category']}/{f['rule']}: {f['excerpt']}")
    return 1 if worst >= args.threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
