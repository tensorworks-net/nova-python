# Publishing keys and roles

An index normally has one key, and only that key can publish. With a policy, several keys can. The index ID stays the same.

**Versions of Nova without shared publishing cannot read an index with a policy**, and there is no way back to one key
without a policy. Everybody who reads the index has to update first.

| Role | What it allows |
| --- | --- |
| `publish` | Publish files, folders, names and metadata |
| `mint` | Add keys to `publish` |
| `revoke` | Remove keys from `publish` |
| `root` | Change every role and every number of signatures |

A role is a `Quorum`: up to 64 public keys, and how many of them have to sign. `Quorum([a, b, c], required=2)` needs two of
three. `mint` and `revoke` can be left out. Then only `root` can do it.

## Start with a policy

```python
policy = Policy(
    publish=Quorum([owner.public_key, writer_public]),
    root=Quorum([owner.public_key]),
    mint=Quorum([issuer_public]),
    revoke=Quorum([remover_public]),
)
version = draft.publish(owner, policy=policy)
```

The signers must meet both `root` and `publish`.

## Change it

```python
from dataclasses import replace

draft = Draft.open(store, index_id)
current = draft.version
policy = replace(current.policy, publish=Quorum([*current.policy.publish.keys, new_writer_public]))
draft.change_policy(policy, issuer, parent=current.id)
```

This also works for an index that has one key and no policy yet. Its key has all roles until then. A change publishes a
version that has the same contents, and leaves unpublished edits in the draft. `parent` is the version whose policy you looked
at. If it is no longer the current one, you get `ConflictError` and can look again.

With more than one signature, pass all signers at once: `draft.publish([alice, bob])`. Nova does not collect signatures over
the network. A signer can be your own object that asks another machine.

## Good to know

- Removing a key affects later versions. What it signed before stays valid.
- A key can have several roles. Remove a stolen key from all of them.
- `mint` can add any key, also one that its holder controls. `root` can do everything.
- If you lose so many root keys that the rest cannot meet `root`, nobody can repair the roles.
- `index.signer` is the key that founded the index, and readers check it with `trusted_signer`. `index.version.signers` lists
  who signed this version.
- Everyone who stores the index can see its keys and roles, also if the contents are encrypted.
- Roles have nothing to do with peering and encryption keys, which control who can fetch and read.
