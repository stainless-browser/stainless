# Update signing

*From preview.16.* Stainless checks that an update comes from its publisher, not only from the right
server. [`components/release/update-trust.json`](../components/release/update-trust.json) names the
two public keys that a build trusts. A fork can set both to `null` to build with unsigned updates.

## What a signature proves

An updater with pinned keys accepts a release only if one of those keys signed its version, build,
target, payload size and SHA-256. GitHub, a [mirror](update-mirrors.md) or a network attacker can
then no longer supply a changed or invented build. The updater also refuses:

- **An expired feed.** A signature is valid for 90 days.
- **An older feed than one it has already accepted**, even if the signature is genuine.
- **An unsigned release.** There is no fallback to the unsigned feed.

It does not prove that the build is free of bugs or matches the source, and it does not replace
Apple's Developer ID signature or notarization. It cannot protect a first download, so check
that as described in [Install Stainless](install-macos.md).

A source can still hide a new release. If the newest signed information this Mac has seen has
expired and nothing newer is offered, the updater says so. A Mac that has never installed a signed
update has nothing to compare and gets no such warning.

## Files

Each signed release has both feeds. Previews without pinned keys read the first and keep updating.

| File | Content |
| --- | --- |
| `stainless-preview.json` | The unsigned feed, unchanged |
| `stainless-preview.signed.json` | `signed`: the statement as JSON text. `signatures`: public keys and Ed25519 signatures as hex |

The statement holds the feed, `issued` and `expires` in Unix seconds, `security_floor` and
`revoked_keys`. The signature covers `stainless-update-statement-v1`, a line feed and the exact
`signed` text.

The updater keeps what it has seen in
`~/Library/Application Support/Stainless Updater/update-trust.json`.

## Set up the keys

Stainless pinned its keys on 2026-12-24. These steps are for a fork or a replacement key. Work in a
terminal on the build Mac. Two keys are needed:

- The **release key** signs every release.
- The **recovery key** is the spare. It can also sign releases, and only it can revoke the release
  key. Keep it apart from the release key.

1. Create both keys, each with its own passphrase of at least 14 characters. The release script
   looks for the release key in `~/.signing/stainless`; `SIGNING_DIR` names another folder than
   `~/.signing`. Put the recovery key on an encrypted external drive:

   ```sh
   mkdir -p ~/.signing/stainless && chmod 700 ~/.signing ~/.signing/stainless
   ./tools/stainless update-key create ~/.signing/stainless/release.key
   ./tools/stainless update-key create /Volumes/StainlessRecovery/recovery.key
   ```

2. Copy each key file to a second place and store the passphrases in a password manager, not beside
   the files. Then check every copy:

   ```sh
   ./tools/stainless update-key check PATH
   ```

3. Put the two printed public keys in `release_key` and `recovery_key` in
   `components/release/update-trust.json`, add a release note, and open a pull request.
4. Run `update-key check` again from that branch. It must report "the pinned release key" and
   "the pinned recovery key". **A wrong public key locks installed browsers out of updates.**

Key files are encrypted with AES-256-GCM under a key derived from the passphrase (PBKDF2,
1,000,000 rounds) and are readable only by you. The tool asks for passphrases in the terminal only.
Never put a passphrase in GitHub, CI or a chat, or beside its key file.

The encrypted key files are also in the repository's Actions secrets
`STAINLESS_UPDATE_RELEASE_KEY` and `STAINLESS_UPDATE_RECOVERY_KEY`. No workflow uses them, and
without the passphrases, which are not in GitHub, they cannot sign. GitHub does not show a secret
again, so they are not a backup.

## Sign a release

The release script signs with `~/.signing/stainless/release.key`. It asks for the passphrase after
the package is built:

```sh
./scripts/release.sh --isolated-host VERSION
```

For a key in another place, add `--update-key PATH`. The default key is then not used, so name every
key that must sign.

By hand, between `package` and `publish`:

```sh
./tools/stainless sign-update dist/VERSION ~/.signing/stainless/release.key
```

This adds the signed feed to the package and to `SHA256SUMS`. `publish` and release CI refuse a
package whose signature is missing, expired or does not match the source's policy.

The first release with pinned keys is installed by the old updater, which cannot check the
signature. Protection starts with the update after it.

## Critical security releases

Set `security_floor` in `update-trust.json` to the build that contains the fix, and leave it there.
A browser that is rolled back below that build, or still runs an older one, shows a warning in the
updater status. The rollback still happens, because a browser that does not start cannot update.

## Replace or revoke a key

Installed browsers trust the keys they were built with, so a new key needs an old one beside it.
Repeat `--update-key` to sign with several keys.

| Situation | What to do |
| --- | --- |
| Planned change of the release key | Pin the new key. Sign with the new **and** old key for as long as older installs should update |
| Release key lost | Pin a new release key. Sign with the new key **and** the recovery key |
| Release key stolen | As for a lost key, and add the stolen public key to `revoked_keys`. Browsers that see this release stop trusting the stolen key |
| Recovery key lost | Pin a new recovery key. Sign with the release key, which older installs still trust |
| Recovery key stolen | Pin a new recovery key and tell users to install the new version by hand. Older installs cannot revoke this key |
| Both lost | Pin new keys. Installed browsers must be replaced by hand |

While `revoked_keys` is not empty, every release must also be signed with the recovery key.

Revocation reaches only browsers that receive the new release. Until then, someone with the stolen
key **and** control of GitHub or a chosen mirror can still offer those browsers a build.
