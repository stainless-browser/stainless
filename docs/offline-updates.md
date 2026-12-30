# Update from a file

*From preview.17.* You can update a Mac that cannot reach GitHub or a
[mirror](update-mirrors.md) with files that you download on another computer. They get the same
checks as an automatic update.

## Steps

1. On a computer with internet access, open the newest preview on
   [Releases](https://github.com/stainless-browser/stainless/releases) and download
   `stainless-preview.signed.json` and `Stainless-VERSION-macos-arm64.zip`. Do not unpack the ZIP.
2. Copy both files into one folder on the other Mac, or onto a USB drive.
3. There, click the **S icon** in the menu bar, choose **Update From File...** and select
   `stainless-preview.signed.json`. Stainless finds the ZIP by itself. macOS may ask whether
   Stainless Updates can open that folder.
4. When it says the update is ready, choose **Restart to Update**.

A file update always needs the whole ZIP. The `.patch` files of a release are only for
[automatic updates](update-signing.md#patches).

The JSON file may be renamed, for example to `stainless-preview.signed (1).json`. The ZIP must keep
its name.

## What is checked

- The [Stainless signature](update-signing.md) on the JSON file, including its expiry and whether
  this Mac has already seen newer release information.
- That the version is newer than the installed one and fits this Mac.
- The ZIP's size and SHA-256 from the signed file, on a private copy, so the original cannot be
  swapped after the check.
- The unpacked app, as for every update.

If a check fails, Stainless says which one and the installed app stays as it is. Every attempt is
recorded in the [activity history](audit-log.md).

## Limits

- A signature is valid for 90 days. After that the files are refused, so download newer ones.
- Preview.15 and earlier published no signed file, so they cannot be installed this way.
- A Mac without a connection cannot know that a newer version exists. Check Releases yourself.
- A development build without signing keys does not install updates from files.
