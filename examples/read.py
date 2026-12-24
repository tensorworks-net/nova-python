"""List or search an index, and download what it finds.

python examples/read.py --seed 192.0.2.1:47480 --search rain --to downloads INDEX
"""

import argparse
from pathlib import Path

from tensorworks_nova import Client


def main() -> None:
    """Run the program."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", help="UDP address of a node, as host:port. Without it, look on the local network")
    parser.add_argument("--search", default="", help="words to look for")
    parser.add_argument("--to", type=Path, help="folder for downloads")
    parser.add_argument("index", help="index ID, nova: URL or invite")
    args = parser.parse_args()

    with Client(seeds=[args.seed] if args.seed else [], lan=not args.seed) as client:
        index = client.open(args.index)
        print(f"{index.name}, version {index.sequence}, {len(index)} entries, founded by {index.signer}")
        if args.to:
            args.to.mkdir(parents=True, exist_ok=True)
        for entry in index.search(args.search):
            print(f"{entry.id:6} {entry.size:12} {entry.name!r}")
            if args.to and not entry.is_index:
                print("       saved as", index.download(entry, args.to))


if __name__ == "__main__":
    main()
