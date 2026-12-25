# Risky downloads

*Current source.* Installed previews do not have this yet.

Stainless asks before it keeps a downloaded program, installer or script. Until you answer, the file
stays in your downloads folder under a temporary name ending in `.crdownload`, so it cannot be opened by
accident.

- **Download unverified file** gives the file its real name.
- **Delete from history** throws it away.

Both are in the download notice in the toolbar and on `stainless://downloads`, where the first is in the
item's menu. That page also shows the site that started the download and the file's SHA-256. If the
publisher shows a checksum, compare the two before you keep the file.

## What is held

The types that Chromium marks as risky on a Mac, for example `.dmg`, `.pkg`, `.command`, `.sh`, `.jar`,
`.scpt`, `.mobileconfig` and `.webloc`.

Not held:

- other types, including archives such as `.zip`. A program inside an archive is not seen;
- a file whose place you chose yourself in the **Save** dialog;
- a type you set to open automatically.

## The setting

**Settings > Downloads > Ask before keeping programs, installers and scripts** is on by default. When it
is off, Chromium's own rule applies: it asks only if you had not visited the site before today, and never
for an address you typed yourself. A change is recorded in the [audit log](audit-log.md), without any
file or site.

## What this does not do

Nobody checks the file. Stainless has no virus scan and no reputation service, and the question says
nothing about whether a file is safe. macOS still marks the file as downloaded, so Gatekeeper checks it
when you open it.
