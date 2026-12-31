# Import from another browser

Open **Settings > You and Stainless > Import bookmarks and settings**.

1. Choose a browser, or a bookmarks file.
2. Click **Preview**. Stainless reads the data and shows how much it found, with a few examples. It saves nothing yet.
   For form entries you see only the names of the fields, not what you typed there.
3. Choose what you want and click **Import**.

If you choose another browser, you need a new preview.

| Browser | What Stainless can import |
| --- | --- |
| Google Chrome, Microsoft Edge, Brave, Arc, Vivaldi, Opera, Chromium | Bookmarks, history and form entries of each profile |
| Firefox | Bookmarks, history and form entries |
| Safari | Bookmarks. Safari is in the list only if macOS lets Stainless read its files (**System Settings > Privacy & Security > Full Disk Access**) |
| Bookmarks file (`.html`) | Bookmarks |

Passwords and cookies of other browsers based on Chromium are encrypted with a key that only that browser may use.
Stainless doesn't ask for it. Export the passwords there and [import the file into the vault](vault.md#import-from-another-password-manager).

Everything stays on this Mac, and the data of the other browser doesn't change. It can stay open, but close Firefox first.
Stainless keeps history for 90 days, so the preview and the import leave out older pages. Extensions and open tabs are
not imported.
