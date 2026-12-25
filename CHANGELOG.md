# Changelog

## 0.1.0 (2026-12-25)

First version: read, search, download, publish and serve Nova indexes, with publishing policies, private indexes, and discovery
through seeds and the local network.

- Records, parts of the catalog and small files of a folder are requested up to 512 at a time. Before, each took a round trip.
- Peers compress what they send with zstd when it arrives sooner that way. `compression=False` turns it off for a `Client` or a
  `Server`. Python 3.14 has zstd itself, and older versions of Python get the `zstandard` package.
- Both changed the protocol, and the handshake is now `NOVAID03`. Peers with the earlier handshake `NOVAID02` cannot connect.
