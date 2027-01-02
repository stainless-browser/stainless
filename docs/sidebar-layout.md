# Sidebar layout

*From preview.21.* All tabs in one sidebar that has the color of the [space](spaces.md), and the page next to it in a rounded frame. It
is off until you turn it on in **Settings > Appearance > Sidebar layout**, or with **Turn Sidebar Layout On or Off** in
the command palette (`Cmd+Shift+P`).

It takes effect at once in every window of the profile, closes no tabs and keeps their order. It uses the vertical
tabs of Chromium, so tab groups, pinned tabs, [tree tabs](tab-tree.md), session restore and extensions work as before.
Turning it off brings back the tab position that you had. Choosing another tab position turns the layout off too.

## Hiding the sidebar

The first button of the toolbar hides the sidebar and shows it again, and so does `Cmd+Shift+L`. What stays is the thin
frame around the page. Move the pointer to the frame on that side to get the sidebar back over the page for as long as
the pointer is on it. The page keeps its size.

The name of the space is at the top of the sidebar, with the menu to switch to another one. In the other layouts it is
in the toolbar.

## Favorites

Pinned tabs are large tiles on top of the sidebar, four in a row. They are the pinned tabs of Chromium, so you add one
with **Pin** in the menu of a tab, drag them to another place, and get them back with the session. They belong to the
window, so each space has its own.

## Folders

A tab group looks like a folder: a row with its name and a folder icon in the color of the group. Click it to fold or
unfold it. A folded one shows the icons of its first three tabs and the number of tabs. Make one with **Add Tab to New
Group** in the menu of a tab.

Chromium cannot put a pinned tab in a group, so the folders are below the favorites, among the open tabs.

## The bottom row

On the left is a button for the downloads page. On the right is a dot for each open space of the profile, in its color.
The one of this window has a ring. Click another one to switch to its window. In a narrow sidebar some dots can be
missing: the menu with the name of the space, at the top, has all of them, also the closed ones.

## The address

The address and its icon are in the middle of the bar. They move to the left when you click the address to change it. A
long address uses the whole bar, and the icon always shows the real state of the connection.

## Colors

**New Space...** and **Edit This Space...** have a **Color**: teal, indigo, rust, green, gold, pink, blue, gray or
none. A new space starts with the first color that no open window has. The color:

- tints the sidebar and the frame, in a shade that fits the light or dark appearance;
- is kept with the window, so it comes back with session restore and when you reopen the space;
- is never written to the settings of the profile, and is not synced.

Without a color, a window has the theme of the profile. Colors show only in this layout.

Incognito and Guest windows never get the color of a space, and a [Relay](relay-profile.md) window stays violet, so
they are always easy to tell apart.

## What is not there yet

In full screen the page has no frame. Each space is a window of its own:
[issue 308](https://github.com/stainless-browser/stainless/issues/308) is about switching between them inside one window.
