"""Compare findings from two complete permission audits."""

import argparse
import json
from pathlib import Path
import re
import stat
import sys

from audit import SENSITIVE_NAMES, WRITABLE_DIRECTORY, is_linux_basename, rules_for_mode


REQUIRED_FIELDS = {"complete", "errors", "findings", "skipped_symlinks"}
REPORT_FIELDS = REQUIRED_FIELDS | {"extra_sensitive_names"}
FindingIndex = dict[tuple[str, str], str]


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def sensitive_policy(extra_names: object) -> frozenset[str]:
    if not isinstance(extra_names, list) or not all(
        isinstance(name, str) and is_linux_basename(name) for name in extra_names
    ):
        raise ValueError("extra_sensitive_names must be a list of Linux basenames")
    extras = frozenset(extra_names)
    if len(extras) != len(extra_names) or extras & SENSITIVE_NAMES:
        raise ValueError("extra_sensitive_names must contain unique additions to the default names")
    return SENSITIVE_NAMES | extras


def index_findings(findings: object, names: frozenset[str]) -> FindingIndex:
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")

    by_path: dict[str, dict[str, str]] = {}
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != {"path", "rule", "mode"}:
            raise ValueError("each finding must contain path, rule and mode")
        path, rule, mode = finding["path"], finding["rule"], finding["mode"]
        if not isinstance(path, str) or (path != "." and not all(
            is_linux_basename(part) for part in path.split("/")
        )):
            raise ValueError("each finding path must be relative to the audit root")
        if not isinstance(rule, str) or not isinstance(mode, str) or not re.fullmatch(r"[0-7]{4}", mode):
            raise ValueError(f"invalid rule or mode for {path!r}")
        matches = by_path.setdefault(path, {})
        if rule in matches:
            raise ValueError(f"duplicate finding for {path!r} and {rule!r}")
        matches[rule] = mode

    for path, matches in by_path.items():
        modes = set(matches.values())
        if len(modes) != 1:
            raise ValueError(f"conflicting modes for {path!r}")
        permissions = int(modes.pop(), 8)
        # The scan root is a directory and the other paths carry type-specific rules.
        file_type = stat.S_IFDIR if path == "." or WRITABLE_DIRECTORY in matches else stat.S_IFREG
        expected = set(rules_for_mode(path.rsplit("/", 1)[-1], file_type | permissions, names))
        if expected != set(matches):
            raise ValueError(f"rules do not match the reported mode and policy for {path!r}")

    return {(path, rule): mode for path, matches in by_path.items() for rule, mode in matches.items()}


def read_report(path: Path) -> tuple[frozenset[str], FindingIndex]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(report, dict) or not REQUIRED_FIELDS <= report.keys() <= REPORT_FIELDS:
            raise ValueError("invalid audit report fields")
        if report["complete"] is not True or report["errors"] != []:
            raise ValueError("expected a complete report with no errors")
        skipped = report["skipped_symlinks"]
        if type(skipped) is not int or skipped < 0:
            raise ValueError("skipped_symlinks must be a nonnegative integer")
        policy = sensitive_policy(report.get("extra_sensitive_names", []))
        return policy, index_findings(report["findings"], policy)
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"{str(path)!r}: {error}") from error


def compare(before: FindingIndex, after: FindingIndex) -> dict[str, list[dict[str, str]]]:
    return {
        "new": [
            {"path": path, "rule": rule, "mode": after[path, rule]}
            for path, rule in sorted(after.keys() - before.keys())
        ],
        "resolved": [
            {"path": path, "rule": rule, "mode": before[path, rule]}
            for path, rule in sorted(before.keys() - after.keys())
        ],
        "still_present": [
            {"path": path, "rule": rule, "before_mode": before[path, rule], "after_mode": after[path, rule]}
            for path, rule in sorted(before.keys() & after.keys())
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare complete Linux permission audit reports.")
    parser.add_argument("before", type=Path, help="original audit JSON report")
    parser.add_argument("after", type=Path, help="later audit JSON report of the same scope and policy")
    args = parser.parse_args()
    try:
        before_policy, before = read_report(args.before)
        after_policy, after = read_report(args.after)
        if before_policy != after_policy:
            raise ValueError("sensitive-name policies differ")
    except ValueError as error:
        parser.exit(2, f"{parser.prog}: {error}\n")

    print(json.dumps(compare(before, after), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
