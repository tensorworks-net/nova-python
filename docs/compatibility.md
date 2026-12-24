# Compatibility

This package implements the wire format in Nova's
[protocol specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md). Its tests read indexes that Nova made,
and run against the Nova command-line client in both directions.

| Index | Older versions of Nova | Nova with shared publishing |
| --- | --- | --- |
| One key (the default) | Yes | Yes |
| With a publishing policy | No, they reject it | Yes |

Requests for search, aggregation and routing on remote peers are optional in the protocol. This server answers them as "not
available", and Nova then does the work itself.

## Speed

Hashes of ranges are computed with NumPy, at some tens of MB/s on one core. A server reads a large file once to prepare it, and
keeps the result next to the file.

## Versions of this package

Before 1.0 a minor version can change the API. The changes are in the [changelog](../CHANGELOG.md). It supports Python 3.10 to
3.14. Names that start with an underscore are not part of the API.

## Run the tests

```sh
pytest
NOVA_CLI=/path/to/nova-cli pytest -m interop  # with the real client
NOVA_LAN=1 pytest -m lan                      # sends to the local network
```

`tests/fixtures` has indexes that Nova made. Its keys are public and only for tests.
