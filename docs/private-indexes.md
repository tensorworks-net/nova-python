# Private indexes

Two independent keys make an index private.

- The **peering key** decides who can exchange it. Other peers don't even learn that you have it.
- The **encryption key** decides who can read names, metadata and files. Peers without it can still store the data for you.

```python
keys = IndexKeys(peering=SecretKey.generate(), encryption=SecretKey.generate())
draft = Draft.create(store, "Family photos", keys=keys)
...  # add files
version = draft.publish(key)
server = Server(store, udp_port=47480, keys=[keys.peering])
invite = Invite(version.id, keys).to_text()
```

A reader opens the invite like an index ID: `client.open(invite)`.

**An invite is a secret.** It contains the keys. `repr` and `print` of an `Invite` or a `SecretKey` hide them. Only `to_text`,
`peering_text`, `encryption_text` and `raw` show them. To let someone store the index without reading it, leave out the
encryption key: `Invite(version.id, IndexKeys(peering=keys.peering))`.

Keep a backup of the keys. Without the encryption key nobody can read the index again. The keys cannot be changed: to shut
someone out, make a new index. What they have already stays with them.

The index's name, sizes, times, entry count, signing keys and roles are not encrypted. Equal files in one index look equal to
those who store them. Data in the store on your disk is encrypted if the index is, but not if it only has a peering key.
