# Spaces

*Current source.* Not in an installed preview yet.

A space is a window with a name, such as Work or Travel. It keeps the tabs of one thing together, so you
can switch between them instead of searching through windows.

| Command | What it does |
| --- | --- |
| **New Space...** | Asks for a name and opens a window for it. If a space with that name exists, it switches there |
| **Switch Space...** | Lists the other spaces and brings the one you choose to the front |
| **Next Space** | Goes to the next open space, in the order they were opened |

The commands are in the **Window** menu, the app menu (except Next Space) and the
[command palette](build-macos.md#browser-command-palette). They have no shortcut until you
[set one](keymaps.md). **Name Window...** in the **Window** menu renames a space. An empty name turns it
back into an ordinary window.

The space you switch to takes the place and size of the window you were in. That window stays open behind
it, and its pages keep running. Full screen windows stay where they are.

## Closed spaces

**Switch Space...** also lists spaces you closed. Choosing one brings back its tabs with their history.
They come from the recently closed windows of the profile, so:

- Only the last 25 closed tabs and windows are kept. An older space is gone.
- Clearing the browsing history also removes them.
- After you quit, a closed space that had a single tab comes back as a tab without its name.
- A space with only empty tabs is not kept.
- In Safe Mode they are not listed.

## What a space is not

A space only arranges windows. All spaces of a profile share its cookies, sign-ins, history and
extensions. To keep two identities apart, use two [profiles](profile-isolation.md). A space never holds
tabs of another profile, and other profiles do not see its name. Incognito windows have their own spaces,
which are gone once closed. Guest has none.

## Not there yet

Icons and colors, a switcher that is always visible, moving a tab to another space from its menu, and
keeping closed spaces for as long as you want.
