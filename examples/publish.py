"""Put files into an index and serve it until Ctrl+C. Run it again with the same folder to publish more files.

python examples/publish.py --name "My files" photo.jpg notes/
"""

import argparse
import contextlib
from pathlib import Path

from tensorworks_nova import DirectoryStore, Draft, Server, SigningKey, UnchangedError


def main() -> None:
    """Run the program."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=Path("nova-data"), help="folder for the key and the published data")
    parser.add_argument("--name", default="My files", help="name of a new index")
    parser.add_argument("--udp", type=int, default=47480, help="discovery port, which readers use as their seed")
    parser.add_argument("--lan", action="store_true", help="announce the index on the local network")
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()

    store = DirectoryStore(args.dir)
    key_file = args.dir / "key.json"
    if key_file.exists():
        key = SigningKey.load(key_file)
    else:
        key = SigningKey.generate()
        key.save(key_file)

    heads = store.heads()  # this program keeps one index in its store
    draft = Draft.open(store, heads[0].index_id) if heads else Draft.create(store, args.name)
    for path in args.paths:
        if path.is_dir():
            draft.add_folder(path)
        else:
            draft.add_file(path)
    with contextlib.suppress(UnchangedError):
        version = draft.publish(key)
        print(f"Published version {version.sequence} of {version.name!r}")

    with Server(store, udp_port=args.udp, lan=args.lan) as server:
        print(f"Index {draft.index_id}")
        print(f"Serving on TCP port {server.port}, seed port {server.udp_port}. Press Ctrl+C to stop.", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            server.wait()


if __name__ == "__main__":
    main()
