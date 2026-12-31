# Vault: design and threat model

*Design reviewed on 25 December 2026. Steps 1 to 4 of the [order of work](#order-of-work) are in the source.
[Vault](vault.md) says how to use it.* It covers [#11](https://github.com/stainless-browser/stainless/issues/11)
and follows the [maintainer's decisions](#decisions-from-the-review). The [order of work](#order-of-work) says
what is built first.

The vault keeps passwords, passkeys, one-time codes, keys, cards and notes of one profile. It is optional:
browsing works the same without it or while it is locked.

## Design in short

| Topic | Choice |
| --- | --- |
| Scope | One vault per profile, off until you create it |
| Where secrets are decrypted | In a separate sandboxed process, the vault worker, without files, network or Keychain |
| Unlocking | Touch ID or the Mac's password, through a key in the Secure Enclave. A passphrase is an optional second way |
| Recovery | A recovery key that you must save during setup. Nobody can reset a vault |
| Passkeys | Portable by default. Each one can be tied to this Mac instead |
| Storage | Each item is encrypted on its own. While locked, not even the list of sites is readable |
| Use | The browser asks for an action, such as "fill this item here". It gets a value only when the action needs one |
| Agents | Handles only, never values. Built when agents exist (#21) |
| Passwords | While a vault exists, new passwords go only there. The vault plugs into Chromium's password manager, which keeps finding forms and offering to save |

## What exists today

- Chromium's password manager encrypts saved passwords with the root's
  [Safe Storage key](profile-isolation.md#per-root-safe-storage-keys). That key is available as long as you
  are logged in to the Mac. There is no lock, and sites and user names are stored in plaintext.
- The app has an ad-hoc signature without an Apple team. Such an app cannot use Keychain access groups, which
  Chromium's own Secure Enclave and Touch ID passkey code needs.

Two facts were tested on an Apple silicon Mac on 2026-12-25 with a small ad-hoc signed program:

- CryptoKit creates a Secure Enclave key, reloads it from its saved form and uses it, without entitlements. A
  key that asks for the user can be created too, and refuses to work while a prompt is forbidden.
- Inside a strict sandbox the Secure Enclave is not reachable. The worker therefore cannot unlock itself.

## Architecture

```mermaid
flowchart LR
  Page["Web page"] -- "form, no secrets" --> Browser
  subgraph Browser["Browser process"]
    UI["Vault pages and prompts"]
    Policy["Origin, lock and reauthentication checks"]
    Unlock["Touch ID and Secure Enclave"]
    File[("Vault file: ciphertext")]
  end
  subgraph Worker["Vault worker: sandboxed, no files or network"]
    Keys["Keys, items and handles"]
  end
  Unlock -- "slot secret, once per unlock" --> Keys
  File <-- "ciphertext" --> Keys
  Policy -- "action and handle" --> Keys
  Keys -- "result of the action" --> Policy
  Policy -- "value for one form" --> Page
```

**The worker** is a Chromium utility process of its own with the `kService` sandbox, one per open vault. It
starts at unlock and ends at lock, so locking also frees its memory. It is written in C++ with BoringSSL,
which the browser already contains. It also reads import files, because parsing untrusted input
belongs in a sandbox.

**The browser process** stays trusted. It shows the prompts, does the Secure Enclave step, writes the file and
passes a value to the page that is filled. It holds a slot secret only while unlocking and a
value only while it is used, then overwrites both. It never holds the vault key.

What the worker adds: a memory error in the browser process does not expose all items at once, a bug in an
import parser cannot reach files, and there is one small place where secrets are handled. It does not
protect from a browser process that is fully taken over while the vault is unlocked: that process can ask for
one item after the other.

### Interface

A versioned Mojo interface, bound by the browser process for one profile. Renderers, extensions and the
network service cannot get it.

| Request | Returns |
| --- | --- |
| `Create(passphrase, enclave key)` | The recovery key to show once, and the new file |
| `Unlock(slot secret, header, index)`, `Load(items)` | A reason if it fails; the items that cannot be read |
| `Import(items, write)` | What is new, already there or refused; ciphertext if it is written |
| `List()` | Titles, user names and sites, without secrets |
| `Put(item)`, `Remove(item)`, `ReplaceSlots(…)` | Ciphertext to write |
| `StartSharing()`, `LoadSharing(row)` | Ciphertext to write; whether the row could be read. For sync |
| `AskForKeys()`, `StopSharing()`, `AcceptKeys(keys)` | Ciphertext to write. For sync |
| `CheckSharing(vaults, keys)`, `LetVaultIn(vault)` | Public keys and wrapped keys for sync, and which vaults wait. For sync |
| `DescribeSynced(items)`, `AddSynced(item)` | What the lists show of other versions and deleted items; ciphertext to write. For sync |
| `StartMerge(items)`, `FinishMerge(stamps, keep)` | Ciphertext for sync, and which items to remove or cannot move; ciphertext to write. For sync |
| `FindPasswords(origin)`, `GetHandle(item, field, action)` | Handles |
| `Use(handle, action, origin)` | Only what the action needs |
| `ImportFile(file, passphrase, write)` | What is in a CSV, CXF or exported file, without secrets, and ciphertext to write |
| `CreatePasskey(site, user)` | A public key and ciphertext to write |
| `CreateSshKey(title)` | Ciphertext to write. The list has the public keys |
| `AnswerSshRequest(message, agreed)` | The public keys, or a signature after the user agreed |
| `ListClientCertificates()` | The certificates, without keys |
| `SignWithCertificate(item, algorithm, data)` | A signature for a TLS connection |
| `FindPasskeys(site, allowed)` | The passkeys for exactly this site, without keys |
| `SignWithPasskey(item, data, hash)` | A signature, if the data is for the passkey's site |
| `Export(passphrase)` | An encrypted file |

There is no request for locking: the browser process closes the connection and the process ends, also when it
does not answer. If the file cannot be written, the vault locks, because the worker already uses the new state.

Actions are `fill`, `copy` and `reveal`. Later steps add `sign` (SSH, client certificate), `code`
(one-time code) and `header` (an API token for one HTTPS origin). For `sign` and `code` the stored key never
leaves the worker. An API token cannot be used yet, only copied and shown.

The private key of a passkey never leaves the worker except in an encrypted export, and nothing outside the
worker can write one. A new passkey is a P-256 key. An imported one can also be Ed25519 or RSA.

Items stay encrypted in the worker too. Only what the list shows is kept readable; a secret is decrypted when a
handle is used. Copies that messages and libraries make are not overwritten one by one. They are gone when the
process ends.

### Handles

A handle is a random 128-bit number that the worker maps to one item, field, action, origin and
connection. It works once and for 60 seconds. A try with another action or origin uses it up, and
changing the item drops it. It means nothing on another connection, in another profile or after a
restart. Locking ends the worker, so every handle is gone at once, without a list to clean up.

## Keys

```text
Secure Enclave key ─┐
passphrase (scrypt) ┼─ each opens a slot ─> vault key ─ HKDF ─┬─> wraps one random key per item
recovery key ───────┘                                         └─> seals the index and the header
```

- The **vault key** is 32 random bytes made in the worker. It is stored only wrapped, once per slot.
- **Slots** have a public key, which is stored, and a secret, which is not. The public key is enough to wrap a
  new vault key, so changing the passphrase does not need the recovery key. The header is authenticated with a
  key from the vault key and is checked at every unlock, so nobody can add a slot of their own.
- **Enclave slot:** a P-256 key that needs the user's presence, which macOS checks with Touch ID or the login
  password. Wrapping agrees a secret between it and a new key that is used once, and derives the wrapping key
  with HKDF-SHA-256, bound to the vault ID and both public keys. The saved form of the key works only in the
  enclave that made it.
- **Recovery slot:** 256 random bits, shown once as 14 groups of 4 letters and digits with a checksum. An
  X25519 key is derived from it, and the vault key is wrapped with HPKE (RFC 9180). You type part of it back
  before the vault is ready, and setup does not finish without it. It is never stored, logged or put on the
  clipboard by itself.
- **Parts of the recovery key,** optional: Shamir's secret sharing over GF(2^8) with the polynomial of AES, for each
  byte of the key. The numbers of parts are fixed: any 2 of 3, or any 3 of 5. A part is 40 bytes, shown as 16
  groups: how many are needed and its number (1 byte), a random number that all parts of one key share (3), the share
  (32) and a checksum (4). Fewer parts than needed say nothing about the key. The worker makes and combines them, in
  constant time, and the slot is the same as for one key, so the vault file does not say which kind it is. Neither
  BoringSSL nor CryptoKit has this, so it is about 60 lines of our own, checked against parts from the separate
  Python program.
- **Passphrase slot,** optional: scrypt with N = 2^17, r = 8 and p = 1, about 128 MiB, then the same as for
  the recovery key. The values are stored, and lower ones are refused. Argon2id would be the first choice, but
  Chromium does not contain it, and scrypt is accepted where it is missing. The numbers are the minimum of the
  [OWASP page](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), checked on
  25 December 2026.
- **Items** use AES-256-GCM with a new random key for every version of an item. The vault ID, item ID, version
  and format are authenticated, so items cannot be swapped.
- Only these standard constructions are used, all from BoringSSL and CryptoKit except the parts. CryptoKit exists only for Swift,
  so one small Swift file is compiled with the Swift compiler that Chromium pins, and links the Swift library
  that is part of macOS.

Replacing the recovery key or the passphrase makes a new vault key and wraps all item keys again. An old copy of
the vault file still opens with the old key. The page says so, and suggests changing the passwords
themselves after a leak.

## Storage

A SQLite file, `Stainless Vault`, in the profile's folder, with a header, one row per item and a sealed
index of all items and their versions.

- Titles, sites, user names and notes are inside the encrypted items. Visible to someone with the file: that a
  vault exists, the number of items, rough sizes (padded to 256 bytes) and when the file changed.
- The index finds removed, swapped or older rows. An older copy of the **whole** file is valid and is **not**
  detected.
- A vault that shares its items through [sync](sync-design.md#the-vault) has one more row, in a table of its own: its
  secret for that, the shared keys, and which change of each item it merged last. It is sealed with another key from the
  vault key. An older version of Stainless leaves the table alone. If that version makes a new vault key, the row cannot
  be read any more, and the vault works without sharing until another one lets it in again.
- `VaultBridge` in the browser process merges an open vault with sync, a second after one of them changes. It only sees
  ciphertext. Sync saves first and the vault's file second, so a merge can stop anywhere. If others deleted more than 50
  items, or more than a quarter and at least 10, it waits for the user's answer.
- A vault gets the shared keys from another one, after the user agreed on both devices. The worker compares what sync has
  about all vaults with its own, and says what to write and which vaults wait. The browser only moves the bytes.
- Starting to share, letting a vault in and accepting the device that let this one in each ask for Touch ID or the
  password. Turning it off does not, and the next merge deletes what sync has about this vault. A copy of the vault on
  another Mac, for example from a backup, keeps its own.
- The row also lists the vaults that may have the last shared key. If one of them leaves, its device is removed, or this
  vault's recovery key is replaced, the worker makes the next key. It is in this file before others get it.
- Two Macs can have copies of one vault, for example from a backup. For sync they are one vault, with the recovery key
  that was replaced last on either Mac. Only that one brings the synced items back. The file on the other Mac still opens
  with its own.
- If all other devices are lost, a waiting vault takes the shared keys with the recovery key of any vault that shared
  before. The page offers that only when no other device is in the group, because a device of the group could write keys
  of its own for a lost vault. The next check finds that the lost vaults are gone, and makes a new key.
- Other versions of an item and deleted items are only in sync's file, encrypted with the shared key. The vault's page
  lists them while the vault is open: titles, user names and which fields differ, but no secrets. Choosing one version
  leaves a third one listed. **Keep both** saves the other version in the vault before sync forgets it.
- **Known gaps:** if two vaults turn sharing on for the first time at the same moment, each has a key of its own, and one
  of them has to turn it off and on again. A copy of a vault that turns it off and on again gets a key pair of its own.
  It and the other copy then write their record again and again while both are open.
- An unknown format or a damaged header is refused, never repaired or reset. A damaged item is reported and
  the others stay usable.
- Backups and update snapshots copy the file as it is. On another Mac the enclave slot does not work,
  so the recovery key or the passphrase is needed.
- An older browser refuses a newer format instead of rewriting it.

## Locking

The vault locks when:

- the Mac sleeps, the screen locks or the user switches
- nothing was used from it for 15 minutes, which you can change (1 minute to 8 hours, or never)
- you choose **Lock Vault**, the profile closes, the browser quits or the worker crashes

While locked, a password field shows only **Unlock vault**. It does not say whether there is an item for the
site, because the browser does not know. Browsing, history, bookmarks and downloads keep working. A value that was
already filled stays in the page.

These always ask for Touch ID or the password again, also while unlocked: reveal, copy, export, filling a
card, SSH signing, changing a slot and deleting the vault.

Signing with a client certificate asks too, but the answer counts for that certificate and site for five minutes
or until the vault locks, because a browser opens several connections to one site.

## Filling

- The item's origin must match exactly: scheme, host and port. Chromium also matches other subdomains and
  affiliated sites. The vault does not. If an item belongs to another address of the same
  registrable domain, **Add this site** in the field's list adds the current site's origin with one click. Nothing is
  filled by that click alone. Any other address can only be added on the vault's page.
- Only over HTTPS with a valid certificate, or on this Mac (`localhost`). Never after you clicked through a
  certificate warning.
- Only after you choose the item. Nothing is filled when a page loads. The browser process reads the passwords for
  that origin when the form appears, because Chromium compares them with what you type. The page's process gets
  one only after the choice.
- A form in a frame of another origin is filled only after a prompt that names both sites, every time. Every page
  around it must be one the vault could fill itself, so not plain HTTP.
- A site whose address looks like one of your saved sites gets a warning and no suggestion. The check reuses
  Chromium's lookalike code and runs in the worker, on this Mac.
- If a site has a passkey, it is offered before the password.

## Passkeys on websites

The vault is one more authenticator in Chromium's own passkey dialog (`VaultAuthenticator`, a
`device::FidoAuthenticator` of the type `kVault`). Chromium checks the site and builds the request; the worker signs.

- Every use asks for the user, also while the vault is open. For a locked vault, opening it is that question. So
  passkeys are always user verified.
- With a vault, the dialog asks where a new passkey goes instead of choosing a place itself. If the site already has
  one in the vault, it learns so only after the user agreed.
- A site gets a new passkey only after the vault's file is written.
- Passkeys report no AAGUID, so a site does not learn which program keeps them. They count as backed up and have no
  signature counter.
- A locked vault cannot say whether it has a passkey, so the dialog offers it without knowing. It is not offered to
  requests that want an answer at once, nor for Chromium's silent upgrade of a password to a passkey.
- `isUserVerifyingPlatformAuthenticatorAvailable()` is true if there is a vault that a prompt can open. Without it,
  most sites do not offer passkeys.

A new passkey can be **only on this Mac**. Its P-256 key is made in the Secure Enclave and cannot leave it. The vault
keeps what the enclave needs to use the key again, encrypted like everything else.

- The worker still checks the site. Then it hands the enclave's data to the browser process, which lets the enclave
  sign. The enclave asks for the user itself, and takes the answer that the vault's question just got.
- The site learns that the passkey is not backed up, and so that losing the Mac loses it.
- It is left out of exports. With the vault on another Mac it stays in the list, but does not sign.
- The secret of the PRF extension is in the vault, not in the enclave. Only signing is tied to the Mac.

## Copying

Copied values are marked as concealed and transient, so clipboard managers that respect the marks skip them.
They are removed after 60 seconds, or when the browser quits, if the clipboard still holds them. Another program can
read the clipboard until then. Universal Clipboard does not get the copy.

## Items

| Kind | First version | Notes |
| --- | --- | --- |
| Password | Yes | Through Chromium's `PasswordStoreBackend` |
| One-time code | Yes | Copied, or filled into the site's own pages. The worker makes a code for a page only if the item lists its exact origin |
| Secure note, API token | Yes | Tokens can be injected once developer tools need them |
| Passkey | Second | Portable by default: recovered and exported with the vault. When you create one you can tie it to this Mac instead; it is then lost with the Mac |
| Card, address, persona | Third | Card security codes and PINs are never saved. An address has a name, email and phone too, so each one is a persona |
| SSH key | Fourth | Sign only, through an SSH agent that is off by default. New ones are Ed25519 |
| Client certificate | Fourth | Sign only, next to those of the macOS keychain. Imported from a PKCS#12 file |

Email aliases work with any provider that delivers all addresses of a pattern to one mailbox. The vault makes them from
the site and the item, and contacts nobody. Making or blocking them at a provider is not planned. Password managers that are extensions keep working as they do in
Chromium; the vault then stays off for passwords.

**Import** is always started by you: this profile's saved passwords, a CSV file or a
[CXF](https://fidoalliance.org/specifications/download-credential-exchange-specifications/) file. A preview
shows what is added, without values. Setup offers to import the profile's saved passwords. Afterwards you are
asked whether to delete them from Chromium's store. They are never deleted without that question.

**Export** writes CXF, FIDO's exchange format and a Proposed Standard, encrypted with a passphrase. FIDO's transfer
protocol CXP was still a draft in December 2026, so the file around it is an [age](https://c2sp.org/age) file with
scrypt (N = 2^18, r = 8, p = 1). That format is documented and other programs open it. Files that ask for more than
N = 2^20 are refused.

## Other parts of Stainless

- **Incognito:** has no vault of its own. The user can turn on that it fills from the vault of its profile, which is
  off by default. It gets the vault only where something is filled or signed; every place that saves asks for the
  vault of the window's own profile, and Incognito has none. Managed Incognito profiles, Guest and the Relay profile never have a vault.
- **Audit log:** records that a vault was created, a slot changed, or an export or import happened. By default it
  records no use of an item, because that would reveal browsing. Never a site, title or value.
- **Breach checks:** the existing opt-in check can also run on unlocked items, and sends the same five characters
  of a hash. The browser process loads the lists, and the worker compares them.
- **Sync (#12):** each Mac keeps its own vault and keys. Items are encrypted with a separate shared key that only the
  vaults you let in have. The [sync design](sync-design.md#the-vault) describes it. Not in the source yet.
- **Agents (#21):** will get handles with a purpose, an origin and an expiry. `reveal`, `copy` and `export` do not
  exist on their interface. A value that is filled into a page can be read by whoever controls that page, so
  an agent must not be able to read a page that the vault filled for it. That rule belongs to #21 and is a
  condition for giving agents `fill`.

## Threat model

It extends the [architecture threat model](architecture-threat-model.md#threat-model), whose limits also apply.

| Threat | What the design does | What remains |
| --- | --- | --- |
| Stolen Mac, disk copy or backup | Items need the enclave with the user's presence, the passphrase or the recovery key | A weak passphrase can be guessed offline. FileVault still matters for everything else |
| Someone at the unlocked Mac | Idle and screen locks; asks again before values are shown, copied or exported | They can fill sites until the vault locks |
| Phishing or a lookalike site | Exact origin, lookalike warning, passkeys first | A value you type or paste yourself |
| Malicious site or script | No fill without a choice, a prompt for foreign frames, no way to learn whether an item exists | The page that is filled can read the value, and so can its scripts |
| Compromised renderer | No access to the worker. The browser takes the origin from its own records, not from the renderer | It gets the value filled into that site |
| Malicious extension | No vault interface for extensions | An extension with access to a site can read what is filled there |
| Taken over browser process | Never holds the vault key; must ask again for sensitive actions | While unlocked it can request items one by one, and it draws the prompts |
| Malware running as you | While locked, the file is useless without your presence | **Not protected.** It can change the app, imitate its prompts or read memory. The ad-hoc signature gives macOS nothing to tell the real app apart. Accepted for previews; setup and the vault's settings say so |
| Administrator, root or kernel | Nothing | Out of scope |
| Changed vault file | Every item, the index and the header are authenticated | An older copy of the whole file; deletion |
| Crash dumps and swap | The worker turns off crash dumps for itself and locks the memory of its keys | The browser's own dump can hold a value that was in use. Dumps stay on this Mac |
| Malicious import file | Parsed in the sandbox, with limits on size and count | Wrong but valid entries; the preview shows them |
| Leaked handle | Bound to connection, item, action and origin; short, single use | Nothing beyond that one action |
| Lost recovery key | You can make a new one while you can still unlock. In parts, one or two may be lost | **If every slot is lost, the vault is lost** |
| Rogue release | [Signed updates](update-signing.md) | Whoever controls the signing key can ship a build that steals secrets |

## How it will be tested

All data is synthetic. Unit tests and the headless smoke cover everything except the prompt and the native
menus.

| Acceptance criterion of #11 | Test |
| --- | --- |
| Agents cannot get raw values | The interface has no such request. A test calls every action with an agent connection and searches the replies for marked values |
| Wrong origin and lookalikes | Table of hosts, ports, schemes, subdomains, look-alike letters, frames and certificate errors |
| Locking ends handles | Take a handle, lock by each trigger, use it: refused, and the process is gone |
| Sensitive actions ask again | Each one with a fake authenticator that refuses |
| Recovery | Copy the file to a new profile without the enclave slot and open it with the recovery key |

Also: known answers for every key step, a changed bit in every field, an interrupted write at every step, a fuzzer
for the file and the importers, and a search for marked values in files, logs, preferences and crash
dumps. The Touch ID prompt needs a person at an isolated Mac and stays on the list of tests not run until then.

What exists so far runs with `stainless_privacy_unittests --gtest_filter='StainlessVault*'`
([how to build it](build-macos.md)). It covers changed bits in every field, wrong secrets, slots added by
someone else, failed writes, damaged and newer files, replacing the recovery key, and handles that are expired,
used twice or used for something else. The worker runs inside the test there. The headless
smoke starts its real sandboxed process, creates, locks and unlocks a vault on its page, checks that everything that
needs the user is refused, and searches the whole profile for marked values after the browser quit. Tests use this Mac's Secure Enclave with keys that do not ask for the user
and check that a key that asks does not work without a prompt. The fuzz tests run for one second each there. The expected values in `vault_test_vectors.h` come from a separate Python program,
`vault_test_vectors.py`, which does not share code with the vault.

### Checking the prompt

`stainless_vault_prompt_check` makes a new enclave key and a vault in memory, shows the real prompt and forgets
both. Build it like the unit tests, with this name instead, and run it from a terminal in the build folder:

| Do | Expect |
| --- | --- |
| Approve with Touch ID, or with your login password | `The test vault is unlocked.`, then `Signed.` twice without another prompt |
| Press **Cancel** | `Not unlocked: cancelled.` |

The prompt should name the program and say that it wants to unlock a test vault. In the app it will name
Stainless. No test starts this program, because it opens a window.

## Order of work

Each step is one pull request that is useful or harmless on its own. Nothing shows in the app before step 4.

1. File format, keys and slots as a library, with known answers and a fuzzer. *Done:* `components/stainless_vault`
2. The worker, its interface and handles. *Done:* `components/stainless_vault/worker`
3. The Secure Enclave slot with a prototype of the prompt. *Done:* `components/stainless_vault/enclave`. The
   prompt was [checked by hand](#checking-the-prompt) on 26 December 2026
4. Create, unlock, lock, recover and delete a vault, with secure notes. *Done:* `chrome/browser/stainless_vault`
5. Passwords: saving, exact-origin filling, lookalike warning, import from Chromium, and the question for
   frames of other sites. *Done*
6. One-time codes, API tokens, copy and reveal. *Done*
7. CSV and CXF import, encrypted export. *Done*
8. Passkeys: [websites can use them](#passkeys-on-websites), they can be imported and exported, and one can be tied
   to this Mac. *Done*
9. Cards, addresses and personas. Both are filled into forms, a card only after the prompt. Each site can
   get an email alias of its own. *Done*
10. SSH keys and client certificates. The vault makes, imports and exports SSH keys. Its SSH agent answers
    programs on this Mac over a Unix socket. Client certificates are imported and sign in to websites. *Done*

## Decisions from the review

Made by the maintainer on 25 December 2026:

1. **Passkeys are portable by default.** They live in the vault and can be recovered and exported. When you
   create one, you can tie it to this Mac instead. The choice is per passkey.
2. **Malware running as you is not covered, and that is accepted for previews.** The app says so clearly, during
   setup and in the vault's settings. Signing with an Apple Developer ID, which would make such attacks harder,
   must be decided again **before a stable release**.
3. **Everyone saves a recovery key.** Setup does not finish without it.
4. **New passwords go only to the vault** while a profile has one. Importing the old ones is offered, and they are
   never deleted without asking.
5. **Origins must match exactly.** One click adds the current site to an item.
6. **The vault locks after 15 minutes** without use. The time can be changed.
