"""Following indexes that others publish."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

from . import _discovery, _hash, _rpc
from ._channel import Identity
from ._fetch import Fetcher, Peer, Pool
from .access import IndexKeys, Invite, SecretKey, alias, encryption_mark, peering_mark
from .errors import (
    AccessError,
    ConflictError,
    NetworkError,
    NotFoundError,
    NovaError,
    UntrustedSignerError,
    VerificationError,
)
from .index import Index
from .urls import IndexUrl, VersionUrl, parse_url
from .version import Version, verify_chain

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType

    from .keys import SigningKey
    from .store import Store

_PARALLEL = 8


class Client:
    """Follows and reads indexes from peers.

    Example:
        ```python
        with Client(peers=["192.168.1.20:41000"]) as client:
            index = client.open("nova:index:…", trusted_signer="…")
            for entry in index.search("survey 2026"):
                print(entry.name)
        ```

    A client can be used from several threads.
    """

    def __init__(
        self,
        *,
        peers: Iterable[str | Peer] = (),
        seeds: Iterable[str] = (),
        lan: bool = False,
        timeout: float = 5.0,
        store: Store | None = None,
        identity: SigningKey | None = None,
        compression: bool = True,
    ) -> None:
        """Set up a client. It connects when it is first used.

        Args:
            peers: TCP addresses of peers, as `host:port`.
            seeds: UDP addresses of seeds that introduce peers, as `host:port`.
            lan: Listen for peers on the local network.
            timeout: Seconds to wait for a peer to answer.
            store: Keeps verified metadata and small files, so that they are fetched only once.
            identity: A lasting peer key. By default each connection uses a new one, so peers cannot recognize you.
            compression: Accept compressed replies. Peers use it when it is faster.
        """
        self._known = [p if isinstance(p, Peer) else Peer.parse(p) for p in peers]
        self._seeds = list(seeds)
        self._lan = lan
        self._timeout = timeout
        self._store = store
        self._found: list[Peer] | None = None
        self._pool = Pool(Identity(identity, 0) if identity else None, timeout, compression=compression)

    def __enter__(self) -> Client:
        """Use the client in a `with` statement to close its connections."""
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> None:
        """Close the connections."""
        self.close()

    def close(self) -> None:
        """Close all connections. Indexes that this client opened cannot fetch anything more."""
        self._pool.close()

    def add_peer(self, peer: str | Peer) -> None:
        """Ask one more peer from now on."""
        self._known.append(peer if isinstance(peer, Peer) else Peer.parse(peer))

    def discover(self) -> list[Peer]:
        """Ask the seeds and the local network for peers again, and return all that are known.

        Finding a peer does not verify it. That happens on each connection.
        """
        found: list[Peer] = []
        failure: NetworkError | None = None
        for search in (self._introduce, self._listen):
            try:
                found += search()
            except NetworkError as e:
                failure = e
        if failure and not found and not self._known:
            raise failure
        self._found = found
        return self._peers()

    def _introduce(self) -> list[Peer]:
        return _discovery.introduce(self._seeds, self._timeout)

    def _listen(self) -> list[Peer]:
        return _discovery.listen(min(self._timeout, 5.0)) if self._lan else []

    def _peers(self) -> list[Peer]:
        if self._found is None:
            return self.discover()
        return list(dict.fromkeys(self._known + self._found))

    def open(
        self,
        address: str | Invite,
        *,
        keys: IndexKeys | None = None,
        trusted_signer: str | None = None,
        since: str | None = None,
    ) -> Index:
        """Open the newest version of an index that a peer has and that can be verified.

        Args:
            address: An index ID, a `nova:` URL or an invite. A `nova:version:` URL opens exactly that version.
            keys: Keys of a private index, if they are not in the invite.
            trusted_signer: Public key that must have founded the index. Get it through another channel.
            since: Hash of the version you saw last. The result has to continue from it, which protects you against
                peers that offer an old version or another history.

        Raises:
            NotFoundError: No peer has this index.
            VerificationError: What the peers have is not valid, or does not continue from `since`.
            ConflictError: Peers have two signed histories of this index. The longer one does not win.
            UntrustedSignerError: Another key founded the index.
            AccessError: A key is missing or wrong.
        """
        exact = isinstance(address, str) and address.strip().startswith("nova:version:")
        permanent = isinstance(address, str) and address.strip().startswith("nova:index:")
        invite = address if isinstance(address, Invite) else Invite.parse(address)
        keys = keys or invite.keys
        fetcher = self._fetcher(keys)
        start = bytes.fromhex(invite.version)
        chain = self._chain(fetcher, start)
        if permanent and chain[0].sequence:
            raise VerificationError("this is the hash of a later version, not an index ID")
        base = chain[0]
        if trusted_signer is not None and base.signer != trusted_signer.lower():
            raise UntrustedSignerError(base.signer)
        _check_keys(base, keys)
        if not exact:
            chain = self._newest(fetcher, chain, keys.peering)
        if since is not None:
            chain = self._continue(fetcher, chain, since, exact=exact)
        return Index(chain, fetcher, keys)

    def open_version(self, version: str, *, keys: IndexKeys | None = None, trusted_signer: str | None = None) -> Index:
        """Open exactly one signed version by its hash, for example one from `Index.history`."""
        url = VersionUrl(Invite.parse(version).version, 1)
        return self.open(str(url), keys=keys, trusted_signer=trusted_signer)

    def _fetcher(self, keys: IndexKeys) -> Fetcher:
        store = self._store and self._store.realm(peering_mark(keys.peering))
        return Fetcher(self._pool, self._peers(), keys.peering, store)

    @staticmethod
    def _chain(fetcher: Fetcher, version: bytes) -> list[Version]:
        return verify_chain(Version.decode(fetcher.object(version)), fetcher.object)

    def _continue(self, fetcher: Fetcher, chain: list[Version], since: str, *, exact: bool) -> list[Version]:
        """Make sure that a chain contains the version that the caller saw last."""
        seen = _hash.parse(since)
        if seen is None:
            raise ValueError("since is the hash of a version")
        if seen in {v.hash for v in chain}:
            return chain
        try:
            other = self._chain(fetcher, seen)
        except (NotFoundError, NetworkError):
            other = []  # so it is not known which of the two is older
        if not exact and chain[0].hash in {v.hash for v in other}:
            return other  # a peer has the version, but does not announce it
        if other and other[0].index_id == chain[0].index_id and not exact:
            raise ConflictError("the peers have another signed history than the version you saw last")
        raise VerificationError("the peers offer a version that does not continue from the one you saw last")

    def _newest(self, fetcher: Fetcher, chain: list[Version], peering: SecretKey | None) -> list[Version]:
        """The newest version that the peers have, starting from a verified one.

        Two valid heads that do not continue each other are a fork, which only the publishers can resolve.
        """
        base = chain[0]
        index_id = base.index_id
        hidden = alias(peering, bytes.fromhex(index_id))
        token = _rpc.topic(hidden)

        def ask(peer: Peer) -> tuple[int, bytes] | None:
            try:
                reply = fetcher.ask(peer, token, _rpc.HEAD)
                return _rpc.read_head(reply, hidden) if reply else None
            except NovaError:
                return None  # others may know more

        peers = fetcher.peers
        with ThreadPoolExecutor(min(_PARALLEL, max(1, len(peers))), "nova-heads") as pool:
            heads = {head for head in pool.map(ask, peers) if head and head[0] >= base.sequence}
        newest = chain
        known = {base.hash}  # the newest version, and all before it
        for sequence, version in sorted(heads, reverse=True):
            if version in known:
                continue
            # What a peer says is only a hint, so skip a version that does not hold up.
            try:
                found = self._chain(fetcher, version)
            except NovaError:
                continue
            if found[0].sequence != sequence or found[0].index_id != index_id:
                continue
            hashes = {v.hash for v in found}
            if newest is not chain or base.hash not in hashes:
                raise ConflictError(
                    "peers have two signed histories of this index, and its publishers must agree on one"
                )
            newest, known = found, hashes
        return newest

    def resolve(self, url: str, *, keys: IndexKeys | None = None) -> tuple[Index, int]:
        """Open the index that a URL of an entry names, and return it with the ID of the entry."""
        parsed = parse_url(url)
        if parsed.entry is None:
            raise ValueError("this URL names an index, not an entry")
        address = str(parsed) if isinstance(parsed, VersionUrl) else str(IndexUrl(parsed.index_id))
        return self.open(address, keys=keys), parsed.entry


def _check_keys(version: Version, keys: IndexKeys) -> None:
    if version.peering != peering_mark(keys.peering):
        raise AccessError("the peering key does not belong to this index")
    if keys.encryption and version.encryption != encryption_mark(keys.encryption):
        raise AccessError("the encryption key does not belong to this index")
