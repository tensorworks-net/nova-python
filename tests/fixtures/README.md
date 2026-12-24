# Golden data from the Rust reference

- `fixtures.json`: signing keys, the output of each `publish`, the invites and keys of the private index.
- `objects.json`, `private-objects.json`: stored objects by hash, base64. Files over 64 KiB are left out.
- `keys/`: key files. `locked.json` has the passphrase in `fixtures.json`. All keys are for tests only.

`v3` adds `hello.txt` ("hello nova"), `empty.bin` and `large.bin`, then the folder `folder` (`a.txt` "one\n", `sub/b.txt`
"two\n"), then removes entry 1. `v4` is signed by: 0 owner, 1 issuer (adds writer), 2 writer (adds content), 3 remover
(removes owner), 4 owner as root (publish 2 of writer+second, root 2 of owner+second, no mint or revoke), 5 writer and
second. `upgraded` starts without a policy and then gets one. `private` has a peering and an encryption key.

`large.bin` has 1,300,007 bytes: `x = 1`, then `x = (x * 1103515245 + 12345) & 0x7fffffff` and the byte `x >> 16 & 255`.
