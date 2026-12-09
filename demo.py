"""Create the synthetic demo in a new directory."""

import argparse
import json
from pathlib import Path
import sys


def create_demo(root: Path) -> None:
    layout_path = Path(__file__).with_name("examples") / "demo-layout.json"
    layout = json.loads(layout_path.read_text(encoding="utf-8"))
    root.mkdir(mode=0o700)
    root.chmod(0o700)
    for path in layout["directories"]:
        directory = root / path
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)
    for path, mode in layout["empty_files"].items():
        file = root / path
        file.touch(mode=0o600, exist_ok=False)
        file.chmod(int(mode, 8))
    for path, target in layout["symlinks"].items():
        (root / path).symlink_to(target)
    for path, mode in layout["directories"].items():
        (root / path).chmod(int(mode, 8))


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a synthetic Linux permissions demo.")
    parser.add_argument("destination", type=Path, help="a new directory with an existing parent")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required (for example, WSL)")
    try:
        create_demo(args.destination)
    except FileExistsError:
        parser.error("the destination already exists")
    except OSError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
