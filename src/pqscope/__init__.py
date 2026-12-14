"""pqscope - post-quantum crypto migration radar.

Finds quantum-vulnerable algorithm usage in source/config, ranks migration by
exposure (long-lived data + external surface), and maps each hit to a NIST
PQC replacement (ML-KEM / ML-DSA / SLH-DSA). Zero dependencies, evidence-based.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AlgRule:
    id: str
    pattern: re.Pattern
    name: str
    replacement: str
    nist: str
    base_risk: int  # 1-5


ALGS: tuple[AlgRule, ...] = (
    AlgRule("PQ001", re.compile(r"\bRSA\b[^\n]{0,30}?(\b(1024|2048|4096)\b)?" , re.I),
            "RSA", "ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)", "FIPS 203/204", 5),
    AlgRule("PQ002", re.compile(r"\b(ECDSA|ECDSA|secp256r1|P-256|P-384|prime256v1)\b", re.I),
            "ECDSA/ECC", "ML-DSA-65 (FIPS 204)", "FIPS 204", 5),
    AlgRule("PQ003", re.compile(r"\b(ECDH|diffie[-_ ]?hellman|DH)\b", re.I),
            "ECDH/DH", "ML-KEM-768 (FIPS 203)", "FIPS 203", 4),
    AlgRule("PQ004", re.compile(r"\b(SHA-?1|MD5|SHA1)\b", re.I),
            "legacy hash", "SHA-256 / SHA-3 (FIPS 202)", "FIPS 202", 3),
    AlgRule("PQ005", re.compile(r"(crypto\.createCipher|DES|3DES|AES[-_ ]?128)", re.I),
            "legacy symmetric", "AES-256-GCM", "FIPS 197", 2),
)

# Exposure amplifiers: long-lived secrets and external surfaces migrate first.
AMPLIFIERS: tuple[tuple[str, re.Pattern, int], ...] = (
    ("long_lived_key", re.compile(r"(ca|root|master|signing)[-_]?key|private[-_]?key", re.I), 2),
    ("external_surface", re.compile(r"(tls|https|server|listen|0\.0\.0\.0|api)", re.I), 1),
    ("archive_data", re.compile(r"(backup|archive|retention|ledger|audit[-_]?log)", re.I), 2),
)

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXT = {".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".h", ".yaml", ".yml",
            ".toml", ".json", ".conf", ".cfg", ".ini", ".tf", ".md", ".cnf", ".pem"}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    algorithm: str
    replacement: str
    nist: str
    exposure: int
    priority: str
    evidence: str
    amplifiers: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "algorithm": self.algorithm, "replacement": self.replacement,
            "nist": self.nist, "exposure": self.exposure, "priority": self.priority,
            "evidence": self.evidence, "amplifiers": list(self.amplifiers),
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    notes: list[str] = field(default_factory=list)

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.exposure, f.source, f.line))

    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.priority] = out.get(f.priority, 0) + 1
        return out

    @property
    def agility_score(self) -> int:
        """0-100 crypto-agility score; fewer/higher-priority hits = lower."""
        if not self.findings:
            return 100
        penalty = sum(f.exposure for f in self.findings)
        return max(0, 100 - penalty * 3)

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "summary": self.summary(),
            "agility_score": self.agility_score,
            "files_scanned": self.files_scanned,
            "notes": self.notes,
        }


def scan_text(text: str, source: str) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule in ALGS:
            if not rule.pattern.search(line):
                continue
            amps = tuple(name for name, pat, _ in AMPLIFIERS if pat.search(line))
            bonus = sum(weight for name, _, weight in AMPLIFIERS if name in amps)
            exposure = min(10, rule.base_risk + bonus)
            priority = "critical" if exposure >= 7 else "high" if exposure >= 5 else "medium" if exposure >= 3 else "low"
            out.append(Finding(source=source, line=lineno, rule=rule.id,
                               algorithm=rule.name, replacement=rule.replacement,
                               nist=rule.nist, exposure=exposure, priority=priority,
                               evidence=line.strip()[:200], amplifiers=amps))
    return out


def scan_path(root: str) -> Report:
    report = Report()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in SCAN_EXT:
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            report.files_scanned += 1
            rel = os.path.relpath(path, root).replace("\\", "/")
            report.findings.extend(scan_text(text, rel))
    if not report.findings:
        report.notes.append("no quantum-vulnerable primitive matched; config-driven algorithms may still be invisible")
    else:
        report.notes.append("exposure is a heuristic (algorithm risk + long-lived key + external surface), not a CVE score")
    return report


def render_text(report: Report) -> str:
    lines = [
        "pqscope report",
        f"  files scanned : {report.files_scanned}",
        f"  findings      : {len(report.findings)}  agility score: {report.agility_score}/100",
    ]
    for f in report.sorted():
        amps = f"+{','.join(f.amplifiers)}" if f.amplifiers else ""
        lines.append(f"  [{f.priority:<8}] {f.rule} {f.source}:{f.line} {f.algorithm}{amps} exposure={f.exposure}")
        lines.append(f"             -> {f.replacement} [{f.nist}]")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)
