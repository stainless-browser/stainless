# Sync protocol

The bytes behind the [sync design](sync-design.md), for anyone who writes a client or a server. The code is the Rust library [`components/sync`](../components/sync/) with the server
[`components/sync-server`](../components/sync-server/), and
[`tests/vectors.py`](../components/sync/tests/vectors.py) is a second implementation that makes the test vectors. The
browser has a third one in C++, `components/stainless_sync` in the Chromium patches.

Ready: all of it. Until a release syncs, all of this can change without a new version number.

## Building blocks

| What | Which |
| --- | --- |
| Encoding | CBOR in the deterministic form of RFC 8949. Only arrays, byte strings, unsigned numbers, and text for the name of a device. Readers refuse any other form of the same value |
| Signatures | ECDSA with P-256 and SHA-256, as 64 bytes: r, then s |
| Public keys | P-256 points, 65 bytes, uncompressed |
| Key for one member | HPKE (RFC 9180) in base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM. The one-time public key comes first, then the ciphertext |
| Data | AES-256-GCM with a zero nonce, because each key encrypts one message |
| Derived keys | `hkdf(secret, salt, info)` is HKDF-SHA-256 with 32 bytes of output |

`+` joins bytes, numbers in joined bytes are 8 bytes and big-endian, and text in quotes is ASCII without an end mark.
The version is 1.

## Members

A member is `[role, signing key, agreement key]`. Role 1 is a device and role 2 the recovery key. Its ID is the first 16
bytes of `SHA-256("Stainless sync member 1" + signing key + agreement key)`.

The two private keys of the recovery key come from its 32 bytes, each with `DeriveKeyPair` of RFC 9180:

- Signing: from `hkdf(recovery key, "", "Stainless sync recovery sign 1")`
- Agreement: from `hkdf(recovery key, "", "Stainless sync recovery agree 1")`

As text, the recovery key has 14 groups of 4 letters and digits: the [Base32](#pairing) of the 32 bytes and of the first 3
bytes of `SHA-256("Stainless sync recovery key 1" + recovery key)`.

## List of members

An entry is `[content, signature of the author, signature of an added recovery key or empty]`, at most 64 KiB. The content
is itself encoded:

| Field | Meaning |
| --- | --- |
| Version | 1 |
| Group | 16 random bytes |
| Number | From 0 |
| Previous | Hash of the entry before. Zeros in the first one |
| Author | ID of the member that signs |
| Time | Unix seconds. Only for display |
| Added | List of members |
| Removed | List of `[member ID, number of its last batch that counts]` |
| Epoch | From 1 |
| Keys | List of `[member ID, encrypted group key]` |
| Previous key | In a new epoch the encrypted group key of the one before. Otherwise empty |

Signatures cover `"Stainless sync entry 1" + content`. The SHA-256 of the same bytes is the hash of the entry.

An entry is valid if all of this is true:

- It follows the last known entry. Another entry with a known number means that the server showed two lists.
- Its author is a member. The author of the first entry is the device that it adds.
- It adds or removes someone. The author does not remove itself, and nobody comes back with the same keys.
- Afterwards there is exactly one recovery key, at least one device and at most 64 members.
- If the author is the recovery key, it adds a device.
- An added recovery key signs too. Otherwise the server could make up a group around a public key it knows, and lure
  someone into it who has only the recovery key.
- The epoch goes up by one when someone is removed, and stays otherwise. A new epoch has keys for all members, and others
  have them for the added members only.

**Before removing a device,** the author applies everything that is on the server, and afterwards it writes new snapshots.
Snapshots of a removed device do not count any more. With the recovery key, a new device therefore reads everything as
the recovery key first, and then adds itself and removes the others. It saves all that before it sends the entry, because
once the server has it, nothing else has what the old snapshots had.

**Who joins checks one thing more:** a paired device has sent the hash of an entry, which must be in the list. With the
recovery key, that key must be a current member.

### Group keys

A group key is 32 random bytes. For a member it is encrypted with HPKE, with the info `"Stainless sync group key 1"` and
the additional data `group + epoch + member ID`.

The key of the epoch before is encrypted with `hkdf(new group key, group, "Stainless sync previous key 1")` and the
additional data `group + new epoch`. So a new device can read older data that is still on the server.

## Batches and snapshots

Both are `[header, ciphertext, signature]`. The header is itself encoded:

| Field | Meaning |
| --- | --- |
| Version | 1 |
| Group | Its ID |
| Author | ID of the device |
| Entry | Number of the last entry of the list that the author knows |
| Entry hash | Its hash |
| Epoch | The epoch at that entry |
| Kind | 8 bytes, see below |
| Number | Counts all batches of the device from 1. For a snapshot 0 |
| Previous | The device's batch of the same kind before this one, or 0 |
| Covers | For a snapshot, a list of `[device ID, number of its last batch in it]`, sorted by ID and not empty. Otherwise empty |
| Salt | 32 random bytes |

The number of a kind is 1 for the names of devices, 2 for bookmarks, 3 for settings and 4 for the vault, in one byte.

- **Kind in the header:** the first 8 bytes of `hkdf(group key of epoch 1, group, "Stainless sync name 1" + kind)`. It
  stays the same in new epochs, so that the server knows what a snapshot replaces
- **Key of the kind:** `hkdf(group key, group, "Stainless sync kind 1" + kind)`
- **Key of the batch:** `hkdf(key of the kind, salt, "Stainless sync batch key 1")`
- **Plaintext:** the content, the byte `80`, and zeros up to a size of at least 512 bytes that
  [Padmé](https://petsymposium.org/popets/2019/popets-2019-0056.php) allows. At most 1 MiB of content in a batch and
  32 MiB in a snapshot
- **Additional data:** the header
- **Signature:** over `"Stainless sync data 1" + SHA-256(header) + SHA-256(ciphertext)`

A batch or snapshot is valid if its author was a member at the entry it names and that entry is in the list. From a
device that was removed since, only batches up to the last one that counts are valid, and no snapshots. A server can check
all of this without a key.

A device remembers for each kind and device the number of the last batch it applied. The next one must name it as the
previous one. If it names a later one, something is missing. A snapshot moves these numbers forward, never back.

## Records

The content of batches and snapshots of bookmarks, settings and the names of devices. A record has an ID of 16
bytes, which is random unless its kind says otherwise, and numbered fields. So far only the browser's code reads it; for the server and the Rust library it is just bytes.

A **write** is a new value for a field. It has a time, its device, and a list of the writes that its author saw and
replaces. A field has all writes that no other write replaced. The latest one is used, and others that are left are
conflicts if their value differs. If two have the same time, the higher device ID counts as later.

- **Time:** Unix milliseconds times 65,536, or one more than the latest time that the device wrote or saw, whichever is
  higher. Below 2^63. So a write is always later than what it replaces, also with a wrong clock.
- **Field 0** says whether the record exists: one byte, 1, or 0 for a deletion. A deletion lists all writes of the
  record that its author saw. The record is deleted if field 0 has only deletions, and each write of the other fields is in
  the list of one of them. So a change that the deletion did not see keeps the record.
- **Values** have at most 64 KiB. Their meaning depends on the kind and field.

The content is `[1, devices, seen, dropped, records]`:

| Part | Content |
| --- | --- |
| Devices | The IDs that the rest names by their position in this list |
| Seen | For a snapshot, `[device, time]` for the last write of each device that its author applied. Empty in a batch |
| Dropped | `[device, time]` of writes that are too old to keep. Empty in a snapshot |
| Records | `[ID, fields]`, with each field as `[number, writes]` |
| Write | `[device, time, value, saw]`, where `saw` lists `[device, time]`. In a snapshot, only deletions have that list, and only with writes that are still there |

All lists are sorted, without duplicates: devices and records by ID, fields by number, writes, `saw` and `dropped` by
time, then device. Records and fields are never empty.

- **A batch** only has writes of its author, all later than those in the batches before. The author leaves out writes
  that it replaced itself before sending, and then lists what those saw. A device that has not applied a write of another
  device in `saw` fetches more first.
- **A snapshot** is only made when the author has nothing left to send, also no dropped writes. What it has seen but does not have was replaced.
  Two devices merge by keeping a write if both have it, or if one has it and the other has not seen it.
- **Dropping:** a device that has nothing else to send drops the content of a record 30 days after its deletion, the
  deletion after 180 days, and writes that lost after 90 days, or the oldest ones if there are more than 500 conflicts. It
  counts from when it first knew of them itself, and only does so if its clock agrees with the server's. In a record with
  a deletion that lost, that one goes first, because one of the other writes is what keeps the record.
- **Keeping:** if a drop, or merging with a snapshot, leaves a field empty in a record that is still in use on this
  device, it writes the values that it had again. This happens if it changed the record without knowing of the deletion.

### Devices

The record of a device has the device's ID. Field 1 is its name: UTF-8 with 1 to 100 bytes and no control characters. Any
device of the group can write it, so a name proves nothing. A device whose name is missing or not valid is shown without one.

### Bookmarks

Each bookmark and folder is a record with these fields:

| Field | Content |
| --- | --- |
| 1 | Kind, one byte: 1 for a bookmark, 2 for a folder |
| 2 | Place: the ID of its folder, the ID of the folder it was in before, 16 bytes each, and the position |
| 3 | Title |
| 4 | Address |

The bookmark bar, the other bookmarks and the mobile bookmarks have the IDs 1, 2 and 3 (the first byte, the others are 0)
and no records.

- **Order:** items of a folder are sorted by position, byte by byte, then by ID. A position is never empty and never ends
  with 0, so there is always room between two. New ones end with two random bytes.
- **No folder:** an item without a valid place, or whose folder is not there or is a bookmark, is in the other bookmarks.
- **Folders inside each other:** in each circle, the last move does not count, and its item goes to the folder it was in
  before. If it is in a circle again, it goes to the other bookmarks. This repeats, for all circles at once, until there
  are none. Nothing is written for it, as all devices get the same result.
- **Used folders:** if an item's folder is deleted but its content is still there, the device that notices restores the
  folder, and the one that this is in.

### Settings

Each setting is a record. Its ID is the first 16 bytes of the SHA-256 of `Stainless sync setting 1`, then the name, so all
devices have the same one.

| Field | Content |
| --- | --- |
| 1 | Name: 1 to 64 lower-case letters, digits and underscores |
| 2 | Value: UTF-8 with 1 to 1024 bytes |

A record whose name does not fit its ID, or with a name or value that is not valid, is left out. The meaning of a value
depends on the name: for those of [settings transfer](settings-transfer.md) it is `true` or `false`, the name of a
choice, or a whole number. `keyboard_shortcuts` has all [shortcuts](keymaps.md) together, so that they always fit: either
`default`, or `action:key:modifiers` for each one that is not the default, sorted, with spaces in between and the numbers of a
keymap file. A device keeps and passes on settings that it does not know, but does not apply them.

## Requests

Over HTTPS. Bodies are CBOR in the same form, and errors are plain text.

| Request | Body | Answer |
| --- | --- | --- |
| `POST /v1/group` | The first entry | 201. Needs an invitation |
| `DELETE /v1/group` | | 204. Deletes everything of the group |
| `GET /v1/entries?from=N` | | List of entries as byte strings, from number N |
| `POST /v1/entries` | An entry | 204. 409 if it does not follow the last one |
| `GET /v1/batches?after=P&entries=N&wait=S` | | `[snapshots, batches, more, position]`, see below |
| `POST /v1/batches` | A batch | 204, also if it was sent before. 409 if its number is not the next one of the device or its epoch is old |
| `GET /v1/snapshots/ID` | | A snapshot. 404 if another one replaced it |
| `POST /v1/snapshots` | A snapshot | 204. 409 if it has less than the one before or its epoch is old |
| `POST /v1/pairing` | A mailbox ID, 16 bytes | 201. Opens it for 10 minutes. 429 if the group has 5 |
| `PUT /v1/pairing/MAILBOX/SIDE` | A message, at most 1 KiB | 204. 409 if there is another one |
| `GET /v1/pairing/MAILBOX/SIDE?wait=S` | | The message, or 204 if there is none after S seconds |
| `GET /v1/health` | | 204, for everyone |

**Batches** have positions on the server, which only go up. In the answer they are `[position, batch]`, and `more` is 1
if there are more after them. `snapshots` are the IDs of those that replaced something after P. A device applies them
first, or something would be missing. `position` is the P for the next request once all of the answer is applied. With `wait`, the server answers once there is something new or an entry with
number N or higher, at the latest after S seconds and never after more than 50.

**A snapshot** covers batches of its kind. The server deletes them and the snapshot before.

**Errors:**

- 401: a wrong signature, a wrong clock, or a device that does not belong to the group. A device that was removed can
  still get the entries up to the one that did it, and nothing else. So it does not have to trust the server that it was
  removed
- 403: a wrong invitation, too many devices, or a device that the administrator blocked. It keeps its data and tries again
- 409: the device first has to fetch what is new
- 413: too large
- 429: too many requests
- 507: the storage is full. A snapshot can make room, but only from a device that has nothing left to send

### Who may ask

`POST /v1/group` has the header `Authorization: Stainless-Invitation CODE`. All others, except for messages of
pairing and the health check, have
`Authorization: Stainless-Sync` with `[member ID, Unix seconds, signature]` in hexadecimal digits. The signature covers
`"Stainless sync request 1"` and an encoded list of these, where 1 to 3 are byte strings:

1. The address of the server: scheme, host in lower case, and the port unless it is the usual one. No slash at the end
2. The method
3. The path with its query
4. The Unix seconds, at most 5 minutes from the server's clock
5. SHA-256 of the body

The server finds the group by the member, so a member belongs to one group only.

## Pairing

A paired device makes a code of 16 random bytes and opens the mailbox `hkdf(code, "", "Stainless sync mailbox 1")`, first
16 bytes. In the address the ID has hexadecimal digits. The user enters the code on the new device.

**The code as text** is Crockford's Base32 of the 128 bits and two zero bits: 26 letters and digits, shown in groups of 4
with dashes. Readers accept lower case, spaces and no dashes, `O` for `0`, and `I` or `L` for `1`.

| Side | From | Content |
| --- | --- | --- |
| `request` | The new device | `[1, member, name]`. The name has 1 to 100 bytes and no control characters |
| `answer` | The paired one | `[1, group ID, number of an entry, hash of the entry]` |

A message is `[salt, ciphertext]` with 32 random bytes of salt. The key is
`hkdf(code, salt, "Stainless sync join request 1")`, or with `answer`, and there is no additional data. So the server can neither
read nor change a message, nor send one back as the other.

1. The paired device reads the request, shows the name and asks the user.
2. After a yes it adds the entry with the new member to the list and sends the answer.
3. The new device reads the list as a member. It must have the entry of the answer, and the new device as a member.

## Items of the vault

Only an open vault reads these. For all others they are bytes inside a record. What the keys are for is in the
[design](sync-design.md#the-vault).

- **Shared key:** 32 random bytes. Its ID is the first 16 bytes of `hkdf(shared key, "", "Stainless Vault sync 1 key ID")`
- **Key pair of a vault:** X25519. The private key is
  `hkdf(32 random bytes of the vault, vault ID, "Stainless Vault sync 1 vault key")`
- **Wrapped for a vault:** HPKE in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. The info is
  `"Stainless Vault sync 1 wrap"`. The additional data is the vault ID, one byte, and the ID of the shared key. The byte
  is 1 for the key pair of the vault, and 2 for the public key of its recovery slot
- **Sealed content:** the ID of the shared key, a random nonce of 12 bytes, and the ciphertext of AES-256-GCM. The
  plaintext is the length of the content in 4 bytes, the content, and zeros up to a multiple of 256 bytes

| Content | Key | Additional data |
| --- | --- | --- |
| An item, at most 60 KiB | `hkdf(shared key, "", "Stainless Vault sync 1 item")` | `"Stainless Vault sync 1 item"`, ID of the shared key, ID of the item |
| The list of vaults that may get the next key, 1 to 64 | `hkdf(shared key, "", "Stainless Vault sync 1 vaults")` | `"Stainless Vault sync 1 vaults"`, ID of the shared key |

The records of the vault have one field each. In field 1 is the sealed content of an item, whose ID the record has. Field
2 has the public keys of a vault, and field 3 all shared keys for it. Both have the vault's ID.

| Field | Content |
| --- | --- |
| 2 | The byte 1, the public key of the vault's key pair, and the one of its recovery slot. 65 bytes |
| 3 | The byte 1, the number of keys in one byte, the keys, and the approval. Keys are sorted by generation, then by ID. The key for new items is the last one |

A key in field 3 is its ID, its generation in one byte, the key wrapped for the vault, and wrapped for its recovery slot,
and a voucher, 209 bytes. The approval is a
list of vaults with only this one, sealed with the last key. So a vault with that key knows that another one let this
vault in.

Any device of the group can write both fields, and wrap a key of its own. A vault that waits cannot tell such a key from
the right one, and would encrypt its items for that device. So both sides name the device whose signature is on the
record, and the user agrees to it on both.

**The next key.** A vault makes one, with the generation after the last one, when

- a vault that may have the last key is gone from field 2, has other public keys there without an approval for them, or
  the device that wrote it was removed from the group
- its own recovery key was replaced

It then writes field 3 for itself and all vaults that are left, and deletes the records of the ones that are gone. The
voucher is `hkdf(a key of the generation before, ID and generation of this key, "Stainless Vault sync 1 next key")`, or
zeros for the first key. A vault takes a key by itself only if a key that it has already made the voucher. So a device of
the group that was never let in cannot replace the key. Two vaults can make a key of the same generation at once. All
vaults then keep both, and use the one with the higher ID. An approval only counts if it is sealed with the last key, so a
vault that left has to ask again.

**Copies of a vault** on two devices have the same ID and key pair, but each can replace its recovery key. A vault that
finds other public keys in its own field 2 keeps them if the key pair is its own, and field 3 has an approval for exactly
them, sealed with a key of the last generation. An older approval can be for a recovery key that was replaced, so the
vault then writes its own again.

**With all devices lost,** a new vault opens field 3 of a lost one with the recovery key of that vault. The approval has to
be for exactly that vault.

A vault that left still has the old keys, so it could make vouchers. It cannot send them once its device is out of the
group. A device that only turned vault sync off stays in the group: whoever controls it could give the others a key of
their own. Remove a device from the group if you do not trust it.

A device whose vault was changed names the
write that the vault merged last as the one it saw, so later writes of others stay as conflicts. If the other version
was changed later, the device writes its own first and then that one again. It writes nothing if sync has a newer version
than the one the vault compared.

An entry of that list is the vault ID, the public key of its key pair and the one of its recovery slot, 80 bytes in all.
Entries are sorted by vault ID, and each vault is there once.

## Test vectors

[`vectors.json`](../components/sync/tests/vectors.json) has a group with three devices, two recovery keys and three epochs,
a pairing, a signed request and an answer to it, with all secrets. All of them are made up. To make it again (it needs the Python package `cryptography`):

```sh
python3 components/sync/tests/vectors.py
```

The browser's tests read a copy, `components/stainless_sync/test_vectors.json` in the Chromium patches. A test of
`components/sync` fails if the two differ.

Those for the items of the vault are in `components/stainless_vault/vault_test_vectors.h` in the same patches, made by
`vault_test_vectors.py` next to it.
