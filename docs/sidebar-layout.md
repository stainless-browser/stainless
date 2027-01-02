# Sidebar layout

All tabs in one sidebar that has the color of the [space](spaces.md), and the page next to it in a rounded frame. It
is off until you turn it on in **Settings > Appearance > Sidebar layout**, or with **Turn Sidebar Layout On or Off** in
the command palette (`Cmd+Shift+P`).

It takes effect at once in every window of the profile, closes no tabs and keeps their order. It uses the vertical
tabs of Chromium, so tab groups, pinned tabs, [tree tabs](tab-tree.md), session restore and extensions work as before.
Turning it off brings back the tab position that you had. Choosing another tab position turns the layout off too.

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

[Issue 285](https://github.com/stainless-browser/stainless/issues/285) has the whole plan. Still missing are hiding the
sidebar completely, a slimmer bar above the page, favorites as tiles and folders for pinned tabs. In full screen, and
while the sidebar is collapsed, the page has no frame.
