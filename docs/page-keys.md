# Vim keys on pages

Single keys can scroll, follow links and change tabs, as in Vim. Turn it on in **Settings > Accessibility**:
**Move around pages with Vim keys**. It is off by default.

| Keys | What they do |
| --- | --- |
| `j` `k` `h` `l` | Scroll down, up, left, right |
| `d` `u` | Scroll down or up by half a page |
| `gg` `G` | Go to the top or the bottom |
| `f` | Put a label on each link, button and field in sight. Type a label to click it |
| `F` | The same, but open the link in a new tab in the background |
| `H` `L` | Go back or forward |
| `r` | Reload |
| `J` `K`, or `gT` `gt` | Go to the previous or next tab |
| `t` `x` `X` | Open a tab, close this one, open the last closed one again |
| `/` `n` `N` | Find on the page, then the next or previous match |
| `o` | Go to the address bar |
| `yy` | Copy the address of the page |
| `i` | Send all keys to the page, until `Esc` |
| `Esc` | Take the labels away, or leave a text field |

The page gets each key first. If it uses the key itself, or you are typing in a field, Stainless does nothing. Some
pages listen to keys without saying that they used them. Press `i` there.

## Limits

- Labels are only in the page itself, not in frames from other websites. Scrolling works in the frame that has the focus.
- A page can notice that labels appeared, but not read them or what you type.
- A few pages ignore clicks that don't come from a mouse.
- The keys can't be changed, and there are no counts such as `5j`. Other [shortcuts](keymaps.md) can be changed.
- They do nothing in the built-in PDF viewer.
