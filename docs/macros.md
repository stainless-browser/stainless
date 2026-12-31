# Macros

A macro runs several steps under one name. Write macros in **Settings > System > Macros**, one per line: a name, a
colon, and the steps with commas between them.

```text
# Lines like this one don't count.
Morning: https://mail.example.com, https://news.example.com
Read it big: duplicate tab, zoom in, zoom in
```

Run one from the command palette (`Cmd+Shift+P`): type its name and press Return.

## What a step can do

- Open a web address, with `https://` or `http://`, in a new tab. Write a comma in an address as `%2C`.
- One of: `new tab`, `close tab`, `duplicate tab`, `restore tab`, `back`, `forward`, `reload`, `zoom in`, `zoom out`,
  `zoom reset`, `history`, `downloads`, `bookmark manager`.

Nothing else is allowed. A macro can't open or lock the vault, change a setting, delete data, read a page, click in it
or run a script. Stainless checks this when you save and again before it runs.

A macro stays in its window, and stops at the first step that can't run, such as `back` with no page to go back to. The
palette then says so. There can be 50 macros with 20 steps each.

Macros belong to one profile. They are not synced, not in exported settings, and off in Safe Mode. Incognito windows
show those of their profile.
