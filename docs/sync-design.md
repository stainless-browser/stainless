# Sync: design and threat model

*Design reviewed on 27 December 2026. In releases from preview.19, as an
experiment. The [order of work](#order-of-work) says what is there.* It covers the sync part of
[#12](https://github.com/stainless-browser/stainless/issues/12). The [decisions](#decisions-from-the-review) are at the
end. Backups are separate and already started:
[encrypted backup files](profile-isolation.md#encrypted-backup-files). The exact bytes are in the
[sync protocol](sync-protocol.md).

Sync keeps chosen data of one profile the same on your own devices. A server you run passes on encrypted data that it
cannot read. Sync is off until you set it up, needs no Stainless account, and browsing works the same without it.

## Design in short

| Topic | Choice |
| --- | --- |
| Scope | One sync group per profile. Incognito, Guest and Tor modes never sync |
| Server | You run it. It stores ciphertext and passes it on. There is no Stainless server |
| Who can read | Only paired devices. The server has no key and cannot reset one |
| Adding a device | A one-time code or QR code from a paired device, which then approves with Touch ID or the login password |
| Removing a device | At once for everything new. What it already has stays on it |
| Conflicts | Different fields merge. The same field changed twice keeps one value in use and the other in a list for you |
| Data | Bookmarks and an allowlist of settings first. The vault only if you turn it on. Spaces and extensions once they can be synced |
| All devices lost | A recovery key, as for the vault. Without it the data on the server is lost |

## What syncs

| Data | First version | Default | Notes |
| --- | --- | --- | --- |
| Bookmarks | Yes | On | Title, address, folder and order |
| Settings | Yes | On | The allowlist of [settings transfer](settings-transfer.md) without its protections and what applies to all profiles, and [shortcuts](keymaps.md) |
| Vault | Second | Off | Encrypted once more, so that only an open vault can read the items. See [the vault](#the-vault) |
| Spaces | Later | On | Today a [space](spaces.md) is only a named window of the session. It needs a store of its own first |
| Extension list | Later | On | Names and versions, not data. Waits for [#15](https://github.com/stainless-browser/stainless/issues/15) |
| Workspace state | Later | Off | Waits for [#18](https://github.com/stainless-browser/stainless/issues/18) |
| History and open tabs | Later | Off | Not in this design. Each gets its own switch and needs its own rules for size and deletion |
| Audit log | Later | Off | Each device keeps its own log; others get a copy to read. Waits for logs per profile |

Never synced: cookies and sign-ins, passwords outside the vault, site permissions, certificates and
anything that protects you or decides where traffic goes: cookie blocking, threat lists, breach checks, proxy, DNS,
firewall rules, blocking exceptions, update mirrors and local models. Otherwise one taken over device could weaken all others.

"On" and "off" apply when you set up sync. Setup shows every kind of data with its switch before anything is sent.

## Architecture

```mermaid
flowchart LR
  subgraph Mac["Device"]
    subgraph Browser["Browser process"]
      Stores[("Bookmarks, settings")]
      Engine["Sync engine: what changed, when to send"]
      Enclave["Device keys in the Secure Enclave"]
      Queue[("Outbox and state: ciphertext")]
    end
    Worker["Sync worker: sandboxed, no files or network"]
    Vault["Vault worker"]
  end
  Server["Your sync server: ciphertext only"]
  Other["Your other devices"]
  Stores <--> Engine
  Engine <-- "changes in plaintext, batches encrypted" --> Worker
  Enclave -- "group keys, signatures" --> Worker
  Engine <-- "encrypted vault items" --> Vault
  Engine <--> Queue
  Engine <-- "HTTPS" --> Server
  Server <-- "HTTPS" --> Other
```

- **The sync worker** is a sandboxed utility process, like the vault's. It encrypts, decrypts, checks and parses. What
  comes from the server is untrusted, so it is parsed there and never in the browser process.
  The browser process signs for it, but only batches, and one change to the list of devices each time you agree to one.
  So a flaw in the worker is not enough to add a device.
- **State of a device:** the merged records, how far it has read, and what it still has to send. The worker encrypts it,
  and the browser stores it before each batch goes out and after each answer. So after a crash the same batch goes out
  again, never another one with its number. If the state turns out to be an old copy, for example from a backup, and has
  changes of its own, the device reads everything again and then adds what differs.
- **What the browser gets** from the worker is a list of bookmarks, never the content of a batch. With each batch to send
  it gets the state to store first.
- **Requests to the server** go through the network context of the profile, so its proxy and its firewall count. They
  have no cookies, need https unless the server is on this Mac, and never follow a redirect to another address.
- **When:** a waiting request at the server brings news within seconds. Changes of this device go out after 2 seconds,
  together. After an error it tries again after 5 seconds, then after longer and longer times up to 15 minutes. Local
  changes are stored meanwhile. Old data is dropped once a day, and only while this Mac's clock and the server's differ by
  at most 5 minutes.
- **The browser process** applies changes to bookmarks and settings, which it holds in plaintext anyway. It checks each
  change once more: known kind, known field, valid address, within limits.
- **Bookmarks** keep the ID that Chromium gives them. The browser does not follow single changes. It compares its
  bookmarks and the worker's with the list that both had last. That list, with hashes instead of titles and addresses, is
  in the same file as Chromium's bookmarks, so both are always from the same time. So nothing is lost or deleted by
  mistake after a crash or while Stainless is closed. If the worker had to start again, or its state is an older copy, there
  is no such list, and both sides are added up. A bookmark with a title or address over 64 KB stays on
  its device.
- **Chromium's own sync** is not used for the protocol, keys or server. Its conflict handling picks the local or the remote value
  without telling anyone, which #12 rules out. Its code for reading and changing bookmarks is a candidate for reuse.
- **Network:** requests use the profile's [proxy](proxy-dns.md) and obey its [firewall](firewall.md). Only
  HTTPS with a valid certificate, or `localhost`. The only address contacted is the one you typed.

## Keys

```text
Device A: enclave keys (sign, agree) ─┐
Device B: enclave keys (sign, agree) ─┼─ each opens ─> group key, epoch N ─ HKDF ─┬─> one key per kind of data
Recovery key (sign, agree) ───────────┘                                           └─> what the server sees as the kind
```

- **Device keys:** two P-256 keys made in the Secure Enclave, one to sign and one to agree on keys. They cannot be
  copied, so a stolen copy or a backup of the profile is not a device. They work without a prompt and while the screen is
  locked, or sync could not run in the background. After a start of the Mac, someone has to log in first.
  A Mac without a Secure Enclave cannot sync at first.
- **Group key:** 32 random bytes. It has a number, the epoch, and is replaced whenever a device is removed. Each member
  gets it wrapped with HPKE (RFC 9180) for its own key. The key before is encrypted with the new one, so that a device
  that joins later can read what is still on the server.
- **Batches:** each batch of changes has its own key, derived with HKDF-SHA-256 from the key of its kind of data and 32 random bytes, and is
  encrypted with AES-256-GCM. Group, epoch, kind, device and number are authenticated. The sending device signs the
  result.
- **Recovery key:** 256 random bits, shown once in the vault's form, 14 groups of 4 letters and digits. It counts as a
  member that can add a device. Setup does not finish without it. It is separate from the vault's recovery key.
- Only standard constructions from BoringSSL and CryptoKit, which the vault already uses.

### The list of members

Who belongs to the group is a signed list that only grows: device added, device removed, new recovery key, new epoch.
Each entry has the hash of the one before and the signature of a member. Every device checks the whole list itself.

- The server cannot add a device, because it cannot sign an entry.
- It cannot make up a group for someone who has only the recovery key, because that key signs the entry that adds it.
- It cannot take back a removal from a device that saw it, because that device remembers the last entry.
- It could show two devices different lists. Every batch names the last entry its sender knows, so devices that still
  get each other's batches notice, stop and say so.

## Adding a device

1. On a paired Mac, choose **Add a device**. Stainless asks for Touch ID or the login password and shows a code of 26
   letters and digits. A QR code can come with phones. It works once and for 10 minutes.
2. On the new Mac, choose **Join** and enter the server's address and the code. The Mac
   makes its keys and sends the public ones, encrypted with a key from the one-time code. The server never sees the
   code.
3. The paired Mac shows the new device's name and asks **Add this device?** After your yes it signs the
   entry and wraps the group key for it. It also tells the new Mac, encrypted in the same way, which list of members is the
   right one.
4. The new Mac adds up the bookmarks of both sides and deletes nothing. It says so before you join. It does not list the
   changes or duplicates yet.

If the connection fails in between, both Macs go on once it is back, as long as the code works. The code ends on the paired
Mac after 9 minutes, so that there is time to add the new one. If the new Mac did not hear of the yes in time, it is in
the list but does not sync. The paired Mac says so, and it has to be removed there.

The code has 128 random bits, so the server cannot guess it. A shorter code would need another protocol (PAKE). If
someone gets the code, they still need step 3.

**First device:** enter the server's address and an invitation from its administrator, save the recovery key and type
part of it back. Stainless looks for the server before it makes the key, and the server hears of the group only after you
typed that part. If its answer gets lost, trying again works with the same invitation.

**All devices lost:** choose **Or bring everything back** on `stainless://sync`, and enter the server's address and the
recovery key. The new Mac reads everything, takes the place of all other devices, which are removed, and makes a new
epoch. It saves what it read before the server hears of it, so nothing is lost if Stainless or the connection ends at
that moment. If the server then never got the message, sync says that the server does not know this Mac: turn it off and
enter the key again.

All of this is in the file `Stainless Sync` in the profile's folder: the server's address, what the Secure Enclave needs to
use its keys, the list of members and the encrypted state. A profile without it starts no process and sends no request.

A profile that was copied or restored from a backup has to join again, so a new profile never gets the file of the one
it was made from. Going back after a failed update keeps it.

## Removing a device

Any device can remove any other, after Touch ID or the password. If the server does not answer, it waits.

1. The entry in the list names the last batch of the removed device that counts. Later ones are ignored, even if the
   server delivers them.
2. A new group key is made and wrapped for the others only. New data uses it.
3. The server tells the device only that it was removed, and answers nothing else. That is a convenience: the protection
   is step 2.
4. The device that removed it writes new snapshots with the new key, so the server deletes the old ciphertext.

**A removed device keeps what it already received.** The app says this and suggests changing passwords if the vault was
synced. Nothing is wiped remotely, because a stolen Mac that is offline would not obey.

**Devices** on `stainless://sync` shows each device's name, when it joined and when it last changed something, by its own
clock. A device that only reads leaves no trace there. Each device can rename itself.

## Changes and conflicts

Each bookmark, folder or setting is a record with an ID and fields. The ID is random, but for a setting it comes from its name. A device sends the changed fields with a
logical time (a hybrid logical clock), and which version of the record it saw.

| Case | Result |
| --- | --- |
| Different records, or different fields of one | Both changes apply |
| Same field, one device had seen the other's change | The later one. This is no conflict |
| Same field, neither had seen the other's | Every device picks the same value to use, the one with the later logical time. The other goes to **Conflicts**, with device and date, and can be chosen instead |
| Same new bookmark on two devices | Both stay. The preview when joining offers to merge duplicates |
| Deleted on one device, changed on another that had not seen the deletion | It stays, and **Conflicts** lists the deletion |
| Folder deleted, something added to it elsewhere | The folder comes back with only the new things |
| Two moves that would put folders inside each other | The earlier one counts, the other is listed |
| A profile joins, and the group has another value for a setting | The one of the group. Settings that only this profile changed are added, but not its defaults |
| Shortcuts that this Mac cannot have, for example because macOS uses one | They stay as they are here, and the other devices keep theirs |
| A setting this version does not know | Kept and passed on, not applied |

**Conflicts** leaves out a different order in the same folder: the later one counts. Nothing asks while you browse. A mark in the S menu says that there are conflicts. They stay for 90 days, within the [storage limits](#storage).

### Storage

Sync should stay small, on the server and on each device. These are the defaults:

| What | Limit |
| --- | --- |
| Everything of one group on the server | 50 MB. The administrator can change it |
| Batches since the last snapshot | The device that sends writes a new snapshot once they are larger than the last one, and at least 1 MB. The server then deletes them. If it does not take the snapshot, the next try comes after as many batches again |
| Deletion marks | Without content after 30 days, about 100 bytes each. 180 days |
| Conflicts | Only the field that lost, not the whole record. 90 days, at most 500 |

- When the list of conflicts is full, the oldest one goes first, and **Conflicts** says so.
- When the server is full, it refuses new batches. Changes wait on the device, and the S menu says so. Nothing is
  deleted to make room.

### Deleting

- A deletion is a signed mark that replaces the content. **Undo** is offered for 10 seconds before it is sent. For 30 days,
  **Recently deleted** can bring the item back, on any device. A folder comes back with what was deleted together with it.
- The mark stays for 180 days. **Devices** shows which devices have applied it.
- A device that was away for longer than 180 days does not bring deleted things back: it shows what only it has and
  asks.
- If a change from another device would delete more than 50 records or a quarter of a kind (from 10 records), sync waits and asks
  first.
- Deleting something does not remove it from [backup files](profile-isolation.md#encrypted-backup-files), update
  snapshots or copies of the server's disk. The dialog for deleting synced data says so.

## The vault

*Changed on 29 December 2026 while preparing step 8, with the maintainer's yes.
[What changed](#what-changed-in-this-part) is at the end of this part.*

Syncing the vault has its own switch on each device, off by default, and asks for Touch ID or the password. Passwords
stay encrypted for the sync worker too: it moves items that only an open vault can read.

### Keys of the vault

Each Mac keeps its own vault, with its own vault key, recovery key, passphrase and Touch ID. What the vaults share is a
**shared key**: 32 random bytes that a vault worker makes when the first device turns this on. It encrypts items for
sync and nothing else.

- Each vault keeps the shared key as part of its own encrypted content. It never leaves a vault worker unwrapped.
- Each vault that takes part has an X25519 key pair for this, made in its worker. The private half stays in the vault.
- The shared key is wrapped with HPKE, as in the [vault's recovery slot](vault-design.md#keys), for the key pair of each
  of these vaults and for the public key of its recovery slot.
- The list of vaults it may be wrapped for is itself sealed with the shared key. A device that belongs to the group but
  was never let into the vault cannot add itself.

### Another device

1. The new device turns the switch on. If it has no vault it makes one first, with a recovery key of its own.
2. Its request, with the public halves of its two keys, goes to the others as synced data, signed by the device.
3. The vault's page on a device that already takes part names the new device and asks. After Touch ID or the password,
   its worker wraps the shared key for the new vault.
4. The new device names the device that let it in, and asks too. Any device of the group could wrap a key of its own for
   a vault that waits, and then read what that vault sends.
5. The new vault opens the key, and both merge. The first merge deletes nothing: an item that both have with exactly the
   same content becomes one, and all others stay.

So being a device of the group is not enough to read passwords, and neither is the recovery key of sync.

**All devices lost:** the recovery key of sync brings back the group, and the recovery key of any vault that took part
opens the shared key. Both are needed.

### Items

An item is one [record](sync-protocol.md) with one field: the ID of the shared key and the content, padded to 256 bytes
and encrypted with AES-256-GCM. The ID of the item and of the key are authenticated.

- Merging needs the vault open. While it is locked, encrypted changes are stored and wait.
- The vault remembers for each item which change it merged last and which version it had then. So it knows on opening
  what changed here, what changed elsewhere, and what changed in both. This list is sealed and in the vault's file, in a
  table of its own that older versions leave alone.
- If one item changed on two devices, the later version is used and the vault's page lists the other, for 90 days.
  Nothing about it appears outside the vault. The page offers the version in use, the other one, or both as two items.
  Passkeys, SSH keys and client certificates cannot be there twice.
- Deleting works as for [other data](#deleting), also the question before large deletions. Deleted items can be brought
  back for 30 days, on the vault's page only. Until then sync keeps them, encrypted.
- Passkeys that are only on one Mac do not move. Neither do items above 60 KiB. The page says which ones stay behind.

The other devices of the group can see how many items there are, their rough sizes and when they change, also without
the vault. The server sees that one kind of data changed and roughly how much, but not that it is the vault.

### Removing a device from the vault

After a device is removed, or turns this switch off, the next open vault makes a new shared key before it sends anything,
and wraps it for the vaults that are left. Replacing a vault's recovery key does the same. If two vaults do this at once,
the later key is used, and all vaults keep both.

Items that were sent before stay under the old key until they change, because the removed device could already read them.
The new group key keeps it from getting them again.

Turning the switch off keeps all items on this Mac.

### What changed in this part

The design of 27 December moved the items as they are in the vault's file. That needs one vault key and one recovery key
for all devices:

| Topic | Before | Now | Why |
| --- | --- | --- | --- |
| Vault key | The same on all devices | One for each vault, and a shared key only for sync | A new passphrase or recovery key on one Mac would have to reach all others at the same moment |
| Recovery key | The same everywhere | One for each vault. Any of them opens the synced items | Two Macs that both have a vault could not be joined without replacing one of them |
| Vault's index | Changes | Stays | Older versions can still open the file |
| Conflicts | Both versions stay | The later one is used, the other is listed | As decided for all other data |

The cost is one more key, and one recovery key to keep for each Mac.

### Order of work for the vault

1. The shared key, wrapping, the format of items, and test vectors
2. What the vault remembers of each item, and merging, with random tests on many vaults
3. The kind "vault" in the sync worker and engine
4. The switch, and letting in another device
5. New keys after a removal, and recovery with both keys
6. Other versions and deleted items on the vault's page

This part needs its own review of the code, by someone other than its author. That has not happened. The maintainer decided on
30 December 2026 to release it from preview.19 anyway, marked as experimental on its page and in the release notes. The review
stays required before it loses that mark.

## Protocol

Open, versioned and documented in this repository with test vectors, so others can write a client or a server. Data is
CBOR in its deterministic form over HTTPS.

| Request | What it does |
| --- | --- |
| Create a group | With an invitation. The answer is a random group ID |
| Read or add to the list of members | An addition must build on the last entry, or is refused |
| Send a batch | Refused if its number is not the next one of the device, or its epoch is old |
| Read batches after a position | Also as a waiting request, so changes arrive within seconds |
| Write or read a snapshot | One device replaces old batches with the current state |
| Leave or fetch a pairing message | One-time, gone after 10 minutes |
| Delete the group | Signed by a member |

Each request is signed with the device key over its method, path, content, the server's name and the time.

A refused batch is not lost: the device fetches what it missed, merges and sends again. Changes made offline wait in
the outbox, encrypted.

### What the server learns

| It sees | It does not see |
| --- | --- |
| Random IDs of the group and its devices, and their public keys | Names of devices, people or profiles |
| IP addresses, times and how often a device connects | Which bookmark, setting or site changed |
| Sizes, rounded up to steps | How many records a batch has |
| Which kind of data a batch belongs to, as a number that is random for each group | What that kind is, though sizes and rhythm can hint at it |

## Server

- **Rust with Actix Web**, in this repository next to the protocol, because both share the format and the tests. SQLite
  by default, PostgreSQL if you prefer. Docker Compose with a reverse proxy for the certificate.
- It needs no email address or password. The administrator makes one-time invitations.
- **Limits:** storage and requests per group, size of a batch, number of devices. All can be set.
- **Dashboard:** on its own port, only on `localhost` unless changed, and off without a password. Health, storage, limits, invitations, blocked devices,
  backup and version. Groups appear as random IDs, and there is nothing to look into.
- **No reset:** it cannot let anyone back into a group. The recovery key does that.
- Logs hold no addresses by default.

## Threat model

It extends the [architecture threat model](architecture-threat-model.md#threat-model), whose limits also apply.

| Threat | What the design does | What remains |
| --- | --- | --- |
| Curious or stolen server | Only ciphertext, no names, rounded sizes | The traffic pattern of the table above |
| Malicious server | Signed batches and members; refuses changed, repeated, reordered and missing batches | It can stop delivering. Devices show the last activity of the others |
| Server shows an old state | A device never goes back behind what it saw | A device that joins, or was reset, cannot know that newer data exists until another device connects |
| Server splits the devices | Batches name the last member entry | If it hides them from each other completely, each just looks inactive |
| Server works with a removed device | Devices remember the removal | Someone who joins with only the recovery key could be shown a list from before the removal, continued by the removed device. **Devices** then lists it |
| Someone gets the pairing code | Works once, for 10 minutes, and needs approval on the paired Mac | Approving a device that is not yours |
| Lost or stolen device | Removing it; new keys for everything new | What it already has. FileVault and the vault's lock protect that |
| Taken over paired device | Cannot change protections or where traffic goes; mass deletion waits for a yes | It reads and changes all synced data until it is removed |
| Malware running as you | Nothing | **Not protected**, as for the vault |
| Damaged or malicious data from a device | Parsed in the sandbox, with limits; the browser checks each change again | Wrong but valid bookmarks; undo per device |
| Lost recovery key | A paired device can make a new one | **With all devices gone too, the data on the server is lost** |
| Broken encryption in the future | Server deletes ciphertext after a snapshot | Whoever recorded it could read it later, if P-256 falls to a quantum computer. The version field leaves room for a hybrid scheme |

## How it will be tested

All data is synthetic, and no test contacts a server outside the Mac.

| Acceptance criterion of #12 | Test |
| --- | --- |
| Two devices sync and the server learns nothing | Two profiles and the real server in one run; then search its database, logs and traffic for marked values |
| A removed device gets nothing new | It keeps its keys, and the test gives it all ciphertext from the server directly |
| No silent overwriting | Every pair of changes in every order on two and three devices: same result everywhere, and no lost value without an entry in **Conflicts** |
| The server cannot reset keys | A changed server that adds members, drops, repeats and reorders entries: devices refuse each one |
| Changes are shown before they apply | Joining with different data on both sides |

Also: known answers from a separate program, a fuzzer for the format, an interrupted write at every step, a clock that is
wrong by years, and a device that is 200 days late. The headless smoke covers the pages. Touch ID, QR codes and two real
Macs need a person.

## Order of work

Each step is one or a few pull requests that are useful or harmless on their own. Nothing shows in the app before step 5.

1. *In the source:* the [format](sync-protocol.md) and keys as a Rust library with test vectors: members, epochs, batches,
   snapshots
2. *In the source:* the [server](sync-server.md) with SQLite, limits and Docker Compose, and a command-line client that
   syncs test data
3. The same format in C++ for the sandboxed worker, checked against the vectors (*in the source*), the device keys
   and the worker itself (all *in the source*). The app starts it from step 5 on
4. Merging, with random tests on many devices: records, conflicts, deletions, the time limits, when to
   ask before large deletions, and folders (*in the source*)
5. Setup, pairing, **Devices** and bookmarks. The state of a device, bookmarks in the
   worker, the browser's requests to the server, the engine that decides when to send and read, and the file and
   service of a profile, which can also make a new group, are *in the source*. `stainless://sync` makes a group and turns
   sync off, adds and joins devices, and asks before large deletions. The browser's bookmarks sync. Snapshots keep the
   server small, and **Devices** lists, renames and removes devices. No menu links to the page before someone else has
   reviewed the keys and the list of members
6. Settings, **Conflicts** and **Recently deleted**. The last two are *in the source*, without a mark in the S menu, and
   so are settings with shortcuts
7. The [dashboard](sync-server.md#dashboard) and [PostgreSQL](sync-server.md#postgresql) (*in the source*)
8. The vault

Before step 5 ships in a release, someone other than its author should review the keys and the list of members.

**Not in this design:** portable profiles on a removable drive, which #12 also asks for. They are encrypted storage, not
sync, and get a design of their own.

## Decisions from the review

Answered on 27 December 2026.

| # | Question | Decision |
| --- | --- | --- |
| 1 | Does Stainless run a server? | No. Whoever wants sync runs their own. There might be a paid Stainless server later |
| 2 | Does sync also work without a server, through a shared folder such as iCloud Drive or Syncthing? | Not now |
| 3 | What happens with a conflict? | One value is used and the other is listed. Nothing asks while you browse |
| 4 | Do protections, proxy and firewall settings sync? | Never |
| 5 | Do history and open tabs sync? | Not now, but later |
| 6 | Is the recovery key required? | Yes, as for the vault |
| 7 | One recovery key for sync and vault? | No. Whoever finds the one for sync should not get the passwords |
| 8 | How long do deletion marks and conflicts stay? | 180 and 90 days, within the [storage limits](#storage) |
