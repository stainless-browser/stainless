# Zen browser UX research

Bounded research for [#33](https://github.com/stainless-browser/stainless/issues/33), feeding
[#8](https://github.com/stainless-browser/stainless/issues/8). It records what four Zen
features do, how they compare with what Stainless already has or plans, and an adopt, defer
or reject decision for each idea. It approves no implementation and adds no code, CI or
assets.

## Method and limits

- Sources: Zen's official site, user manual and repository, read on **2026-12-11**. Each
  claim below links its page.
- This is a documentation review. Zen was not installed or run, so anything the manual does
  not state is marked "not documented" instead of guessed.
- Stainless facts come from the [roadmap](roadmap.md), the linked docs and the pinned
  Chromium 159 source.
- Zen is [Firefox-based](https://github.com/zen-browser/desktop) and licensed
  [MPL-2.0](https://github.com/zen-browser/desktop/blob/dev/LICENSE). Stainless is a Chromium
  fork with native Views UI. No Zen code is portable, and none was copied.

## Decisions at a glance

| Idea | Decision | Owner |
| --- | --- | --- |
| Named tab sets with an icon and a switcher | Defer: already planned as spaces | #7, #8 |
| A default container per workspace | Unapproved proposal | Needs a scope decision; would touch #7, #9, #30 |
| Split view from a tab drag, a link menu and shortcuts | Adopt what Chromium 159 supplies; expose it to the keyboard | #8 |
| Split view with up to four panes and a grid | Unapproved proposal | Needs a scope decision; would land in #8 |
| Hide the tab sidebar and reveal it on hover | Defer; require a keyboard toggle for every hidden surface | #8 |
| Hide the toolbar with the address bar | Reject outside full screen | #8, #26 |
| Link preview overlay (Glance) | Unapproved proposal, not adopted | Needs a scope decision; would land in #8 |
| Automatic preview for links in pinned tabs | Reject | None |

Decisions use three words. **Adopt**: fits an approved item and can be built by its owner.
**Defer**: fits an approved item that is not scheduled yet. **Reject**: not wanted.
"Unapproved proposal" means the idea is new scope: nobody may implement it until the scope
review in [#2](https://github.com/stainless-browser/stainless/issues/2) and the owning issue
accept it.

## Workspaces

**Zen.** [Workspaces](https://docs.zen-browser.app/user-manual/workspaces) group tabs by
project or task and replace several windows with sets you switch between. A workspace has a
name and an icon; icons sit at the bottom of the sidebar. The manual mentions shortcuts for
switching but names none. Each workspace can have a default Container Tab. The manual states
that containers separate cookies and sessions, not history or extensions.
[Window Sync](https://docs.zen-browser.app/user-manual/window-sync) mirrors tabs between
windows on one device; cross-device sync is described as planned.

**Stainless.** #7 defines spaces as organization inside one profile, with profiles as the
identity boundary and modes as immutable per-tab policies. #8 lists persistent spaces. Neither
is implemented. [Managed profiles](profile-isolation.md) already separate identities in
different user-data roots, which is a stronger boundary than a cookie container.

| Idea | Decision | Benefit | Accessibility and privacy tradeoffs |
| --- | --- | --- | --- |
| Named spaces with an icon and a visible switcher | Defer to #7 and #8 | Less window juggling; a familiar pattern | Switching must work from the [command palette](build-macos.md#browser-command-palette) and a remappable shortcut, and the switcher must expose names, not only icons, to assistive technology. Space names are local profile data and must stay out of cross-profile surfaces except as metadata. |
| Default container per workspace | Unapproved proposal | Signing in to two accounts side by side | A cookie-only container shares history and extensions, so it can look like isolation without being a profile boundary. Stainless must not label it as identity separation. Any version waits for Privacy Containers in #9 and #30 and the mode rules in #7 (a tab never changes mode in place). |

## Split view

**Zen.** [Split View](https://docs.zen-browser.app/user-manual/split-view) shows "up to 4
tabs side by side". A split starts by dragging a tab from the sidebar onto the left or right
of the open tab, or with "Split link in new tab" in a link's context menu. The active pane
has a drag handle to move it and an unsplit button. Shortcuts switch between horizontal,
vertical and grid layouts and unsplit everything; they can be changed in settings.

**Stainless.** The roadmap records that Chromium 159 already supplies split view, vertical
tabs and tab groups. The pinned source has a new-split-tab command and an "open link in split
view" context-menu command. Pane limits and layouts of Chromium's split view were not measured
for this research.

| Idea | Decision | Benefit | Accessibility and privacy tradeoffs |
| --- | --- | --- | --- |
| Split from a drag, a link menu and a shortcut | Adopt Chromium's built-in split view; add its commands to the command palette and shortcut editor | Compare two pages without a second window | Drag alone excludes keyboard and switch users, so each split action needs a command. No new data leaves the profile. Both panes stay in the tab's own profile and mode. |
| Four panes and a grid layout | Unapproved proposal | Dashboards and monitoring | Four small panes hurt zoom and reflow at large text sizes; focus order and pane labels need design. A custom pane manager would be a long-lived fork of Chromium's tab strip model. |

Follow-up inside approved scope: check which split commands the palette's allowlist can
expose, in #8.

## Compact mode

**Zen.** [Compact Mode](https://docs.zen-browser.app/user-manual/compact-mode) hides toolbars
to give the page more room. It is enabled from the toolbar's context menu or a shortcut.
Depending on the toolbar layout, the sidebar, the toolbar or both hide and reappear when the
pointer reaches the matching edge. Two further shortcuts show the sidebar or toolbar until
pressed again; the manual calls this suitable for heavy keyboard users.

**Stainless.** #8 asks for a familiar Chromium layout with hideable productivity panels.
Chromium's vertical tabs have collapse and expand-on-hover commands in the pinned source, and
macOS full screen can hide the toolbar. Stainless adds no compact mode.

| Idea | Decision | Benefit | Accessibility and privacy tradeoffs |
| --- | --- | --- | --- |
| Hide the tab sidebar, reveal on hover | Defer to #8, using Chromium's collapse and expand-on-hover | More page width on small screens | Hover-only reveal fails keyboard, switch and some magnifier users. Rule for #8: every hidden surface has a persistent keyboard toggle and a menu item, and hiding is never the default. |
| Hide the toolbar and address bar in a normal window | Reject outside full screen | A little more height | The address bar is the origin and security indicator. Hiding it makes spoofing easier and hides mode and profile cues that #7 relies on. Full screen keeps its existing Chromium behavior. |

## Link preview (Glance)

**Zen.** [Glance](https://docs.zen-browser.app/user-manual/glance) opens a link in a view
over the current tab without switching tabs. The default trigger is Alt and click; settings
allow Ctrl or Shift instead, or turning it off. In pinned and Essentials tabs, a link to
another site opens this way with no modifier. The view has three buttons: close (clicking
outside also closes), expand into a new tab, and add as a split. No keyboard path to those
buttons is documented.

**Stainless.** No plan covers a link preview, and no link-preview code was found in the
pinned Chromium's `chrome/browser` sources.

| Idea | Decision | Benefit | Accessibility and privacy tradeoffs |
| --- | --- | --- | --- |
| Modifier and click opens a dismissible preview | Unapproved proposal, not adopted | Peek at a link without losing place | The preview loads the target like a tab: the site sees the visit, with the profile's cookies. It must show its origin, obey the tab's mode, threat-list blocking and download rules, and be reachable and dismissible by keyboard with correct focus return. That is a new privileged surface to secure. |
| Automatic preview for links in pinned tabs | Reject | Keeps a pinned app in place | A plain click would stop meaning "navigate", with no user signal. Unexpected overlays are an accessibility and a spoofing problem. |

## License and naming constraints

- MPL-2.0 is file-level copyleft and its section 2.3 grants no trademark rights. Stainless
  copies no Zen source, CSS, icons, artwork or text.
- Use Stainless's own neutral names (spaces, split view, link preview). Do not ship the names
  Zen, Glance or Essentials.
- Interaction ideas listed here are reimplemented, if ever approved, on Chromium primitives
  under the repository's Apache-2.0 license.

## Outcome for the roadmap

- Nothing here blocks Phase 1, a usable-browser release or v1 readiness.
- Spaces, split view and hideable panels stay with #7 and #8 as already planned. The only
  additions are two design rules for #8: a keyboard path for every split action, and a
  persistent keyboard toggle for every hidden surface.
- Three ideas are recorded as unapproved proposals: a default container per space, split
  view beyond Chromium's built-in one, and a link preview overlay.
- Zen features outside the issue's list (Window Sync, Essentials as a feature, themes) were
  not evaluated.
