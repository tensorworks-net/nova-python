# Peers and servers

## Serve

```python
with Server(store, port=47481, udp_port=47480, lan=True) as server:
    server.wait()
```

`port` is TCP and carries data. `udp_port` is for discovery. New versions are served about a second after they are published to
the store. With port 0 the system picks a free one, see `server.port`. For readers on the internet, open both ports in the
firewall. A server accepts 64 connections, and 16 from one address.

## How others find it

- **By address:** `Client(peers=[...])` with the TCP address.
- **As a seed:** `Client(seeds=[...])` with the UDP address, or `nova-cli --bootstrap 192.0.2.1:47480`. A seed also introduces
  the nodes that registered with it (`Server(seeds=[...])`) to each other. It uses IPv4.
- **On the local network:** with `lan=True` on both sides. Nova apps on the network find it too. The system may ask for
  permission, and on Windows the firewall can block it.

The Nova apps also find each other through a public libp2p network. This package has no part in it. An app can still read from
your server if it knows it as a seed.

## Compression

A server compresses a reply with zstd if that brings it to the client sooner. It looks at the speed of the connection, its own
speed and how much the last replies from the same file shrank. Everything is verified as before, and a reply can never unpack to
more than the client asked for. `compression` turns it off on either side:

```python
client = Client(peers=peers, compression=False)
server = Server(store, compression=False)
```

The length of a compressed reply tells someone who watches the encrypted connection a little about its contents. Turn compression
off if that matters. Files of an encrypted index don't shrink, so they are sent as they are. Stores keep files uncompressed.

## Trust

Connections are encrypted, and peers prove an identity. By default that is a new one each time. Set `identity` to keep one, and
use `Peer(host, port, id=...)` to accept only one peer at an address. Reads from a public index are visible to the peers that
serve it.

`timeout` applies to each step with one peer, not to a whole call. If a peer fails or sends wrong data, the client asks the next
one.
