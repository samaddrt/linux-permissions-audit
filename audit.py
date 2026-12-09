"""Report risky Linux mode bits without opening regular files."""

import argparse
from collections.abc import Iterator
from dataclasses import dataclass, field
import errno
import json
import os
from pathlib import Path
import stat
import sys


SENSITIVE_NAMES = frozenset({".env", "id_ed25519", "id_rsa"})
WRITABLE_DIRECTORY = "world_writable_directory_without_sticky_bit"


def is_linux_basename(name: str) -> bool:
    return name not in {"", ".", ".."} and "/" not in name and "\0" not in name


def parse_sensitive_name(name: str) -> str:
    if not is_linux_basename(name):
        raise argparse.ArgumentTypeError("expected a single Linux basename")
    return name


def rules_for_mode(name: str, mode: int, sensitive_names: frozenset[str]) -> Iterator[str]:
    if stat.S_ISDIR(mode) and mode & stat.S_IWOTH and not (mode & stat.S_ISVTX):
        yield WRITABLE_DIRECTORY
    if stat.S_ISREG(mode):
        if mode & stat.S_IWOTH:
            yield "world_writable_file"
        if name in sensitive_names and mode & 0o077:
            yield "sensitive_file_group_or_other_access"


@dataclass
class Report:
    findings: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    skipped_symlinks: int = 0
    sensitive_names: frozenset[str] = SENSITIVE_NAMES

    def record_mode(self, path: Path, mode: int) -> None:
        for rule in rules_for_mode(path.name, mode, self.sensitive_names):
            self.findings.append({"path": str(path), "mode": f"{stat.S_IMODE(mode):04o}", "rule": rule})

    def record_error(self, path: Path, operation: str, error: OSError) -> None:
        self.errors.append({
            "path": str(path),
            "operation": operation,
            "errno": errno.errorcode.get(error.errno, "UNKNOWN"),
        })

    def as_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "complete": not self.errors,
            "findings": sorted(self.findings, key=lambda item: (item["path"], item["rule"])),
            "errors": sorted(self.errors, key=lambda item: (item["path"], item["operation"], item["errno"])),
            "skipped_symlinks": self.skipped_symlinks,
        }
        extras = self.sensitive_names - SENSITIVE_NAMES
        if extras:
            result["extra_sensitive_names"] = sorted(extras)
        return result


def open_directory(path: str, dir_fd: int | None = None, *, metadata_only: bool = False) -> int:
    access = os.O_PATH if metadata_only else os.O_RDONLY
    return os.open(path, access | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)


def open_root(root: Path) -> int:
    # Open one component at a time so O_NOFOLLOW applies to ancestors too.
    directory = open_directory(root.anchor or ".", metadata_only=True)
    components = root.parts[1:] if root.anchor else root.parts
    try:
        for component in components:
            child = open_directory(component, directory, metadata_only=True)
            os.close(directory)
            directory = child
    except OSError:
        os.close(directory)
        raise
    return directory


def list_entries(directory: int, path: Path, report: Report) -> Iterator[str]:
    try:
        return iter(os.listdir(directory))
    except OSError as error:
        report.record_error(path, "list", error)
        return iter(())


def walk(root: int, report: Report) -> None:
    """Walk using open directory descriptors and close each after processing."""
    root_path = Path(".")
    stack = [(root, root_path, list_entries(root, root_path, report))]
    try:
        while stack:
            directory, parent_path, entries = stack[-1]
            name = next(entries, None)
            if name is None:
                stack.pop()
                os.close(directory)
                continue

            path = parent_path / name
            try:
                mode = os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode
            except OSError as error:
                report.record_error(path, "stat", error)
                continue

            if stat.S_ISLNK(mode):
                report.skipped_symlinks += 1
                continue

            report.record_mode(path, mode)
            if stat.S_ISDIR(mode):
                try:
                    child = open_directory(name, directory)
                except OSError as error:
                    report.record_error(path, "open", error)
                else:
                    stack.append((child, path, list_entries(child, path, report)))
    finally:
        for directory, _, _ in reversed(stack):
            os.close(directory)


def audit(root: Path, sensitive_names: frozenset[str] = SENSITIVE_NAMES) -> Report:
    report = Report(sensitive_names=sensitive_names)
    root_path = Path(".")
    try:
        metadata = open_root(root)
    except OSError as error:
        report.record_error(root_path, "open_root", error)
        return report

    try:
        report.record_mode(root_path, os.fstat(metadata).st_mode)
        contents = open_directory(".", metadata)
    except OSError as error:
        report.record_error(root_path, "open", error)
    else:
        walk(contents, report)
    finally:
        os.close(metadata)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Linux mode bits under one directory.")
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit with status 1 when a complete audit reports findings",
    )
    parser.add_argument(
        "--sensitive-name",
        action="append",
        default=[],
        type=parse_sensitive_name,
        metavar="BASENAME",
        help="add an exact name to the sensitive file policy (repeatable)",
    )
    parser.add_argument("root", help="directory to inspect")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required (for example, WSL)")
    if not args.root:
        parser.error("a directory must be specified")

    report = audit(Path(args.root), SENSITIVE_NAMES.union(args.sensitive_name))
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    if report.errors:
        return 2
    if args.fail_on_findings and report.findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
