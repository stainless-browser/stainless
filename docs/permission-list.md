# Allowed permissions

*Current source.* Installed previews do not have this yet.

**Settings > Privacy and security > Site settings > Allowed permissions** lists everything you allowed
sites to do, on one page. Chromium shows the same settings per site or per permission only.

Each entry shows:

- the site, and the page it is embedded in if the permission only applies there;
- the permission, such as camera or notifications, or the USB, serial, HID or Bluetooth device;
- when you allowed it, when it was last used and when it ends, where the browser knows.

**Remove** returns the permission to its default, so the site has to ask again. Search filters by site or
permission.

## What is in the list

- Permissions you allowed, including those for one visit.
- [Ad blocking](ad-tracker-blocking.md) exceptions, with their end date.
- Rules you added yourself, for example for pop-ups or JavaScript.

Left out:

- Blocked permissions and defaults. They are on the page of each permission.
- Anything a policy or the browser itself allows. You cannot remove it here.
- Files and folders a site may edit. They are under **Site settings > File editing**.
- [Site compatibility](site-compatibility.md) overrides, which have their own list.
- Dangerous sites you chose to visit anyway. That lasts for the browser session and is not saved.
- Permissions given in an Incognito window. They end with that window.

The list is read from the profile's settings when you open the page. It adds no new record of your
browsing and nothing leaves the Mac.

## Tests

`stainless_privacy_unittests --gtest_filter='StainlessPermissionListTest.*'` covers what is listed, dates,
expiry and removal. The browser smoke allows a camera, finds it in the list and removes it there.
Devices and one-visit permissions are not covered by an automatic test.
