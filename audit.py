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


SENSITIVE_NAMES = {".env", "id_ed25519", "id_rsa"}


@dataclass
class Report:
    findings: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    skipped_symlinks: int = 0

    def add_finding(self, path: Path, mode: int, rule: str) -> None:
        self.findings.append({"path": str(path), "mode": f"{stat.S_IMODE(mode):04o}", "rule": rule})

    def record_mode(self, path: Path, mode: int) -> None:
        if stat.S_ISDIR(mode) and mode & stat.S_IWOTH and not (mode & stat.S_ISVTX):
            self.add_finding(path, mode, "world_writable_directory_without_sticky_bit")
        if stat.S_ISREG(mode):
            if mode & stat.S_IWOTH:
                self.add_finding(path, mode, "world_writable_file")
            if path.name in SENSITIVE_NAMES and mode & 0o077:
                self.add_finding(path, mode, "sensitive_file_group_or_other_access")

    def record_error(self, path: Path, operation: str, error: OSError) -> None:
        self.errors.append({
            "path": str(path),
            "operation": operation,
            "errno": errno.errorcode.get(error.errno, "UNKNOWN"),
        })

    def as_dict(self) -> dict[str, object]:
        return {
            "complete": not self.errors,
            "findings": sorted(self.findings, key=lambda item: (item["path"], item["rule"])),
            "errors": sorted(self.errors, key=lambda item: (item["path"], item["operation"], item["errno"])),
            "skipped_symlinks": self.skipped_symlinks,
        }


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


def audit(root: Path) -> Report:
    report = Report()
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
    parser.add_argument("root", help="directory to inspect")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required (for example, WSL)")
    if not args.root:
        parser.error("a directory must be specified")

    report = audit(Path(args.root))
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    if report.errors:
        return 2
    if args.fail_on_findings and report.findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
