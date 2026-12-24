# Contributing

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Run `ruff format --check .`, `ruff check .`, `mypy` and `pytest` before you open a pull request. Changes to the format or the
network code also need `NOVA_CLI=/path/to/nova-cli pytest -m interop`, and come after a change of the
[specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md).

## Release

1. Update `CHANGELOG.md` and `src/tensorworks_nova/_version.py`, commit and wait for CI.
2. `git tag v0.1.0 && git push origin v0.1.0`

The release workflow runs the tests, checks that the tag equals the version, and publishes to PyPI. It has no password: before
the first release, add a [trusted publisher](https://docs.pypi.org/trusted-publishers/) on PyPI for the project
`tensorworks-nova`, with this repository, the workflow `release.yml` and the environment `pypi`. PyPI never accepts the same
version twice.
