# Update mirrors

*From preview.16.* The updater can fetch previews from HTTPS mirrors that you choose, so that
updates do not depend on GitHub alone. There is no built-in mirror, and only you can add one.

## Use a mirror

Open the **S icon** in the menu bar, choose **Update Mirrors** and enter one `https://` address
per line, up to eight. Leave the list empty to use GitHub only. The list is stored on this Mac in
`~/Library/Application Support/Stainless Updater/mirrors.json`.

1. GitHub is always tried first. While it answers, mirrors are not contacted.
2. If GitHub cannot be reached or its download fails, mirrors are tried in order until one answers.
   A mirror that offers the installed version counts as an answer, so later ones are not asked.
3. If GitHub announced a release but its download failed, a mirror can supply only that exact
   version: sizes and SHA-256 come from GitHub or a Stainless signature.

Every source gets the same checks: HTTPS with normal certificate validation, limited redirects,
newer version and build, channel, macOS, architecture, profile schema, size and SHA-256. A mirror
can redirect only within its own origin. It never receives the optional GitHub token, and its
address cannot contain a user name, password or query.

The menu's status details name each source that failed and why. A mirror that is out of date is
reported; Stainless never installs an older build from it.

## Trust

**A mirror cannot change a build:** the updater installs only releases with a valid
[Stainless signature](update-signing.md). A mirror can still hide a new version while GitHub is
unreachable, so add only mirrors you or someone you trust runs. A mirror also sees your IP address and when you check.

## Run a mirror

Any static HTTPS server works. Below the mirror's address it serves:

```text
stainless-preview.json                                  feed of the newest preview
stainless-preview.signed.json                           its signed feed, if the release has one
stainless-preview-vVERSION/stainless-preview.json       the same feed, kept per release
stainless-preview-vVERSION/stainless-preview.signed.json
stainless-preview-vVERSION/SHA256SUMS
stainless-preview-vVERSION/Stainless-VERSION-macos-arm64.zip
stainless-preview-vVERSION/stainless-preview.patches.signed.json          if the release has patches
stainless-preview-vVERSION/Stainless-VERSION-from-OLDER-macos-arm64.patch
```

To add a release, download it, check it, and replace the top-level feeds last:

```sh
TAG=stainless-preview-vVERSION
gh release download "$TAG" --repo stainless-browser/stainless --dir "mirror/$TAG" \
  --pattern 'stainless-preview*.json' --pattern SHA256SUMS --pattern '*-macos-arm64.zip' \
  --pattern '*-macos-arm64.patch'
(cd "mirror/$TAG" && shasum -a 256 -c --ignore-missing SHA256SUMS)
cp "mirror/$TAG"/stainless-preview*.json mirror/
```

[Patches](update-signing.md#patches) are optional. A mirror without them works, but its users
download the whole ZIP. The last command also copies the list of patches to the top level, where
nothing reads it.

Upload the release folder before the top-level feeds, so that no client reads a feed whose payload
is missing. Stainless does not run or endorse a public mirror.
