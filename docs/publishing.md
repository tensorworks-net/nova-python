# Publish and edit

## Stores

A store keeps published data. `DirectoryStore` keeps it in a folder and `MemoryStore` in memory. You can derive from `Store`
for others, such as a database or S3. The folder is not a data folder of the Nova app.

A server shares everything public in a store. Private indexes are kept apart by their peering key, and are shared only by a
server that has the key. Several processes can use the same `DirectoryStore`.

## Signing keys

```python
key = SigningKey.generate()
key.save("key.json", passphrase="a passphrase")
key = SigningKey.load("key.json", "a passphrase")
```

These are the key files of Nova itself. Keep a backup: nobody can publish a new version of the index without its key.
`publish` takes any object with a `public_key` and a `sign` method (`Signer`), so the key can stay in a hardware module.

## A new index

```python
draft = Draft.create(store, "Songs", schema={"year": "integer", "genre": "keyword"})
song = draft.add_file("song.flac", fields={"year": 1984, "genre": "synth"})
album = draft.add_folder("album/")
version = draft.publish(key)
print(version.index_id)
```

The schema is optional. It applies to fields that it names, and others can hold anything that JSON can. `add_bytes` adds data
from memory, and `add_index` lists another public index. Files are copied to the store when you add them. Nobody sees the
changes before `publish`.

With `semantics` you can map fields to public vocabularies such as Dublin Core:

```python
Semantics("schema:Dataset", {"creator": Property("dct:creator", required=True)})
```

## A new version

```python
draft = Draft.open(store, index_id)
draft.rename_entry(song.id, "Song.flac")
draft.set_fields(song.id, {"year": 1985})
draft.remove(album.id)
version = draft.publish(key)
```

Old versions stay readable for everyone who has them, and removed entries stay in them. **You cannot take back what you
published.** IDs of removed entries are not used again.

You can also edit an index that you opened from peers, for example on a second computer: `Draft.checkout(store, index)`. This
copies the records and the history to your store, but no files. Your server then shares only what is in your store, so keep a
peer online that has the files, or download and add them again.

If someone else published to the store in the meantime, `publish` raises `ConflictError`. Start a new draft from the newest
version then. Two computers that publish at the same time without seeing each other create two histories. Readers refuse such
an index with `ConflictError` until one of the histories is gone, also if the other is longer, so agree on who publishes.

Entries with an outside source, such as torrents, can only be published by Nova itself. `publish` refuses to change an index
that has any.
