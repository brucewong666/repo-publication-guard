"""Read-only repository publication checks using only the standard library."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import json
import os
from pathlib import Path
import re
from typing import Any, Iterable


GENERATED_DIRECTORIES = {
    ".cache",
    ".gradle",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "out",
    "target",
}
THIRD_PARTY_DIRECTORIES = {"third_party", "third-party", "vendor", "vendored"}
BINARY_EXTENSIONS = {
    ".7z",
    ".a",
    ".bin",
    ".class",
    ".dll",
    ".dylib",
    ".exe",
    ".gz",
    ".jar",
    ".lib",
    ".o",
    ".obj",
    ".pdb",
    ".pyc",
    ".so",
    ".tar",
    ".tgz",
    ".war",
    ".zip",
}
TEXT_SCAN_LIMIT = 1_048_576
DEFAULT_LARGE_FILE_BYTES = 5 * 1_048_576

SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
        r"password|passwd|secret|token)\b\s*[:=]\s*[\"']?[^\s\"'#,;]{8,}"
    ),
)
BUILTIN_ENTERPRISE_PATTERN = re.compile(
    r"(?i)(?:\b(?:intranet|internal)(?:[./:]|$)|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:corp|internal|local)\b)"
)
ABSOLUTE_USER_PATH_PATTERN = re.compile(
    r"(?i)(?:[A-Z]:[\\/]+Users[\\/]+[^\\/\s\"']+|/(?:Users|home)/[^/\s\"']+)"
)


RULE_MESSAGES = {
    "missing-readme": "A root README file is missing.",
    "missing-license": "A root license file is missing.",
    "missing-security": "A root SECURITY policy is missing.",
    "missing-contributing": "A root CONTRIBUTING guide is missing.",
    "missing-ci": "No GitHub Actions workflow was found.",
    "nested-git": "A nested Git metadata entry could expose history or indicate an embedded repository.",
    "generated-artifact": "A generated build or cache directory is present.",
    "binary-artifact": "A compiled or archive artifact is present.",
    "large-file": "A file exceeds the configured public-repository size threshold.",
    "hardcoded-credential": "A possible hardcoded credential pattern was detected; the matching value is redacted.",
    "enterprise-domain": "A possible private or enterprise domain reference was detected; the value is redacted.",
    "absolute-user-path": "An absolute user-profile path was detected; the user and path value are redacted.",
    "third-party-license": "A third-party code directory has no adjacent LICENSE, COPYING, or NOTICE file.",
    "allowlist-invalid": "The allowlist could not be parsed or has an invalid schema.",
    "scan-target-invalid": "The scan target is not a directory.",
    "file-unreadable": "A file could not be read during the safety scan.",
}


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    message: str
    path: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "severity": self.severity,
            "rule": self.rule,
            "message": self.message,
            "path": self.path,
        }
        if self.line is not None:
            result["line"] = self.line
        return result


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]

    @property
    def summary(self) -> dict[str, int]:
        counts = {"error": 0, "warning": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "repo-publication-guard",
            "version": "0.1.0",
            "root": ".",
            "summary": self.summary,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass
class Allowlist:
    ignore_rules: set[str]
    ignore_paths: list[str]
    ignore_entries: list[tuple[str, str]]
    enterprise_domains: list[str]
    large_file_bytes: int

    @classmethod
    def empty(cls) -> "Allowlist":
        return cls(set(), [], [], [], DEFAULT_LARGE_FILE_BYTES)

    def ignored(self, rule: str, relative_path: str) -> bool:
        if rule in self.ignore_rules:
            return True
        if any(_path_matches(relative_path, pattern) for pattern in self.ignore_paths):
            return True
        return any(
            entry_rule == rule and _path_matches(relative_path, pattern)
            for entry_rule, pattern in self.ignore_entries
        )


def _path_matches(relative_path: str, pattern: str) -> bool:
    normalized = pattern.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if fnmatch.fnmatchcase(relative_path, normalized):
        return True
    if normalized.endswith("/**"):
        prefix = normalized[:-3].rstrip("/")
        return relative_path == prefix or relative_path.startswith(f"{prefix}/")
    return False


def _relative(root: Path, item: Path) -> str:
    try:
        value = item.relative_to(root).as_posix()
    except ValueError:
        return "<external-allowlist>"
    return value or "."


def _list_of_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    return value


def _load_allowlist(file: Path | None) -> Allowlist:
    if file is None:
        return Allowlist.empty()
    data = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("allowlist must be an object")
    ignore_entries: list[tuple[str, str]] = []
    raw_entries = data.get("ignore", [])
    if not isinstance(raw_entries, list):
        raise ValueError("ignore must be a list")
    for entry in raw_entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str) or not isinstance(entry.get("path"), str):
            raise ValueError("ignore entries require rule and path")
        ignore_entries.append((entry["rule"], entry["path"]))
    threshold = data.get("large_file_bytes", DEFAULT_LARGE_FILE_BYTES)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        raise ValueError("large_file_bytes must be a positive integer")
    allowed_binaries = _list_of_strings(data.get("allowed_binaries"))
    ignore_entries.extend(("binary-artifact", item) for item in allowed_binaries)
    return Allowlist(
        ignore_rules=set(_list_of_strings(data.get("ignore_rules"))),
        ignore_paths=_list_of_strings(data.get("ignore_paths")),
        ignore_entries=ignore_entries,
        enterprise_domains=_list_of_strings(data.get("enterprise_domains")),
        large_file_bytes=threshold,
    )


def _finding(severity: str, rule: str, path_value: str, line: int | None = None) -> Finding:
    return Finding(severity, rule, RULE_MESSAGES[rule], path_value, line)


def _add(findings: list[Finding], allowlist: Allowlist, severity: str, rule: str, path_value: str, line: int | None = None) -> None:
    if not allowlist.ignored(rule, path_value):
        findings.append(_finding(severity, rule, path_value, line))


def _has_name(names: Iterable[str], prefixes: tuple[str, ...]) -> bool:
    lowered = [name.lower() for name in names]
    return any(any(name == prefix or name.startswith(f"{prefix}.") for prefix in prefixes) for name in lowered)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_repository(root: str | os.PathLike[str] = ".", allowlist_path: str | os.PathLike[str] | None = None) -> Report:
    """Scan *root* without modifying it and return redacted, relative findings."""
    root_path = Path(root).resolve()
    findings: list[Finding] = []
    if not root_path.is_dir():
        return Report((_finding("error", "scan-target-invalid", "."),))

    allowlist_file = Path(allowlist_path).resolve() if allowlist_path is not None else None
    try:
        allowlist = _load_allowlist(allowlist_file)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return Report((_finding("error", "allowlist-invalid", _relative(root_path, allowlist_file) if allowlist_file else "."),))

    root_names = [item.name for item in root_path.iterdir()]
    if not _has_name(root_names, ("readme",)):
        _add(findings, allowlist, "warning", "missing-readme", ".")
    if not _has_name(root_names, ("license", "licence", "copying")):
        _add(findings, allowlist, "warning", "missing-license", ".")
    if not _has_name(root_names, ("security",)):
        _add(findings, allowlist, "warning", "missing-security", ".")
    if not _has_name(root_names, ("contributing",)):
        _add(findings, allowlist, "warning", "missing-contributing", ".")
    workflows = root_path / ".github" / "workflows"
    has_ci = workflows.is_dir() and any(
        item.is_file() and item.suffix.lower() in {".yml", ".yaml"}
        for item in workflows.iterdir()
    )
    if not has_ci:
        _add(findings, allowlist, "warning", "missing-ci", ".github/workflows")

    configured_domain_patterns = [
        re.compile(re.escape(domain), re.IGNORECASE) for domain in allowlist.enterprise_domains
    ]

    for current_text, directory_names, file_names in os.walk(root_path, topdown=True, followlinks=False):
        current = Path(current_text)
        kept_directories: list[str] = []
        for directory_name in directory_names:
            item = current / directory_name
            relative = _relative(root_path, item)
            if directory_name == ".git":
                if current != root_path:
                    _add(findings, allowlist, "error", "nested-git", relative)
                continue
            if directory_name.lower() in GENERATED_DIRECTORIES:
                _add(findings, allowlist, "warning", "generated-artifact", relative)
                continue
            if item.is_symlink():
                continue
            if directory_name.lower() in THIRD_PARTY_DIRECTORIES:
                try:
                    third_party_names = [child.name for child in item.iterdir()]
                except OSError:
                    third_party_names = []
                if not _has_name(third_party_names, ("license", "licence", "copying", "notice")):
                    _add(findings, allowlist, "warning", "third-party-license", relative)
            kept_directories.append(directory_name)
        directory_names[:] = kept_directories

        for file_name in file_names:
            file = current / file_name
            relative = _relative(root_path, file)
            if file_name == ".git":
                if current != root_path:
                    _add(findings, allowlist, "error", "nested-git", relative)
                continue
            if allowlist_file is not None and file.resolve() == allowlist_file:
                continue
            if file.is_symlink():
                continue
            try:
                size = file.stat().st_size
            except OSError:
                _add(findings, allowlist, "warning", "file-unreadable", relative)
                continue
            if size > allowlist.large_file_bytes:
                _add(findings, allowlist, "warning", "large-file", relative)
            if file.suffix.lower() in BINARY_EXTENSIONS:
                _add(findings, allowlist, "warning", "binary-artifact", relative)
            if size > TEXT_SCAN_LIMIT:
                continue
            try:
                raw = file.read_bytes()
            except OSError:
                _add(findings, allowlist, "warning", "file-unreadable", relative)
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="ignore")
            for pattern in SECRET_PATTERNS:
                match = pattern.search(text)
                if match:
                    _add(findings, allowlist, "error", "hardcoded-credential", relative, _line_number(text, match.start()))
                    break
            enterprise_match = BUILTIN_ENTERPRISE_PATTERN.search(text)
            if enterprise_match is None:
                for pattern in configured_domain_patterns:
                    enterprise_match = pattern.search(text)
                    if enterprise_match is not None:
                        break
            if enterprise_match is not None:
                _add(findings, allowlist, "warning", "enterprise-domain", relative, _line_number(text, enterprise_match.start()))
            path_match = ABSOLUTE_USER_PATH_PATTERN.search(text)
            if path_match is not None:
                _add(findings, allowlist, "warning", "absolute-user-path", relative, _line_number(text, path_match.start()))

    order = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (order[item.severity], item.rule, item.path, item.line or 0))
    return Report(tuple(findings))


def to_sarif(report: Report) -> dict[str, Any]:
    """Convert a redacted report to SARIF 2.1.0."""
    rules = sorted({finding.rule for finding in report.findings})
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        region = {"startLine": finding.line} if finding.line is not None else None
        physical_location: dict[str, Any] = {"artifactLocation": {"uri": finding.path}}
        if region is not None:
            physical_location["region"] = region
        results.append({
            "ruleId": finding.rule,
            "level": {"error": "error", "warning": "warning", "info": "note"}[finding.severity],
            "message": {"text": finding.message},
            "locations": [{"physicalLocation": physical_location}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "repo-publication-guard",
                "version": "0.1.0",
                "rules": [{"id": rule, "shortDescription": {"text": RULE_MESSAGES[rule]}} for rule in rules],
            }},
            "results": results,
        }],
    }
