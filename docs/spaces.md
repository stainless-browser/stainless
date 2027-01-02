# Spaces

*From preview.17. The button, icons and moving tabs to a space came with preview.20.*

A space is a window with a name, such as Work or Travel. It keeps the tabs of one thing together, so you
can switch between them instead of searching through windows.

| Command | What it does |
| --- | --- |
| **New Space...** | Asks for a name and opens a window for it. If a space with that name exists, it switches there |
| **Switch Space...** | Lists the other spaces and brings the one you choose to the front |
| **Next Space** | Goes to the next open space, in the order they were opened |

Once a profile has a space, each of its windows has a button in the toolbar that says which space it is. Its menu
lists all spaces, also closed ones, and can:

- open a new space;
- move the selected tabs to a space, new or not. **Move Tab to Another Window** in the menu of a tab also lists the open
  spaces;
- change the name and icon of the window. Without a name, it is an ordinary window again.

In the [sidebar layout](sidebar-layout.md), a space also has a color.

An icon is an emoji in front of the name, chosen from a list or typed. It makes no other space: `Work` with and without an icon is
the same one.

The commands are in the **Window** menu, under **Spaces** in the three-dot menu and in the
[command palette](build-macos.md#browser-command-palette). They have no shortcut until you
[set one](keymaps.md). **Name Window...** in the **Window** menu renames a space. An empty name turns it
back into an ordinary window.

The space you switch to takes the place and size of the window you were in. That window stays open behind
it, and its pages keep running. Full screen windows stay where they are.

## Closed spaces

**Switch Space...** also lists spaces you closed. Choosing one brings back its tabs with their history.
They come from the recently closed windows of the profile:

- The last 25 closed spaces are kept, however many other tabs and windows you close.
- Clearing the browsing history also removes them. Clearing only a part of it removes only those pages.
- Closing the last tab of a space closes the space, and it can come back with that tab.
- A space with only empty tabs is not kept.
- In Safe Mode they are not listed.

The [new tab page](new-tab-dashboard.md#customize) can show your spaces too. **Customize > Spaces** turns that
on.

## What a space is not

A space only arranges windows. All spaces of a profile share its cookies, sign-ins, history and
extensions. To keep two identities apart, use two [profiles](profile-isolation.md). A space never holds
tabs of another profile, and other profiles do not see its name. Incognito windows have their own spaces,
which are gone once closed. Guest has none.
