# Certificate and connection details

*Current source.* Installed previews do not have this yet.

Stainless shows how a site's encrypted connection was judged, and says so when a site connects in a
weaker way than before. Chromium still decides which certificates are accepted; Stainless only reports
the result, with one exception under [Certificate Transparency](#certificate-transparency).
Everything is worked out on this Mac. Nothing is sent anywhere.

## See the details

Click the icon left of the address, then **Connection is secure > Certificate is valid**. The
**Connection** tab lists:

| Line | What it says |
| --- | --- |
| Trusted because of | The root certificate at the end of the chain, and whether it is a public authority or one added on this Mac |
| Encryption | TLS version, cipher, key exchange and signature, and which of them is outdated |
| Issued for | The names in the certificate, and the one that covers this site |
| Valid | Start, end and days left |
| Site key | Key type and size, and whether the chain has a weak key or signature |
| Public logs | The Certificate Transparency logs that signed for the certificate, and whether they meet Chromium's policy |
| Revocation | Whether the certificate was checked for revocation |
| Pinned keys | Only shown when a site's fixed list of keys was skipped |
| Page content | Images, scripts or forms on this page that are not encrypted |

A line that needs attention starts with ⚠. The **General** and **Details** tabs show every
certificate in the chain, as before.

A page loaded from the cache does not keep all of this. Its lines say so; reload the page to see them.

## Warnings

The connection page of the site information panel and the page's DevTools console name these cases:

| Warning | When |
| --- | --- |
| Trusted by a certificate added on this Mac | The root is not public: added in Keychain Access, in Stainless, or by an organization |
| The certificate authority changed | The site used a public authority earlier in this session and now uses an added one |
| Weaker encryption than before | The TLS version is lower than the best one this site used in this session |
| This site was encrypted before | The page came over plain HTTP after the site used HTTPS in this session |

They never block a page. An added root is normal on a company network, with some antivirus software and
for local development, so check that you know its name.

To notice a change, Stainless remembers up to 1,000 sites, with their TLS version and kind of root. This
stays in memory, separately for each profile and Incognito window session. It is never written to disk,
and it is gone when the browser quits or when you delete browsing history. `localhost` is not reported
for plain HTTP, and each port counts as its own site.

## Certificate Transparency

Public authorities publish the certificates they issue in public logs, and each log signs a promise to do
so. Stainless checks these signatures against the log list built into the app. It does not ask the logs
for a proof that the certificate was really published.

- A certificate without enough promises is reported and not blocked. Chrome blocks it. Blocking needs a
  log list that can be updated faster than the app, which Stainless does not have.
- The list counts as current for 70 days after its date. An older app does not judge, and the line
  says so.
- With a current list, Chromium also applies its limits on authorities it is phasing out, such as
  "only certificates logged before this date". Stainless did not apply those before. They **do** block.

## Revocation

Stainless does not ask the authority whether a certificate was revoked, because that tells the authority
which site you visit. Chrome downloads a list of important revoked certificates from Google instead;
Stainless [removed that download](degoogling.md) and has no replacement yet. A revoked certificate is
therefore refused only when the site itself sends the authority's signed "revoked" status, or when
Chromium blocks the key in its code. The **Revocation** line does not claim a check that did not happen.

## Stricter rules in private modes

Managed Incognito and Guest use stricter rules, which cannot be turned off in those windows:

- **Unencrypted sites:** the browser asks before opening every one, and you can continue. Pages on this Mac
  (`localhost`) are exempt.
- **Certificate errors:** the page is refused, with no link to continue.
- **Unencrypted content in an encrypted page:** no site can be allowed to load it.

To open a device or test site with its own certificate, such as a router, use Standard, where your
settings decide. An Incognito window opened from a Standard window follows Standard's rules.

## Limits

- Warnings are not recorded in the [audit log](audit-log.md), because they would name sites you visit.
  Changed settings are.
- The TLS version is compared, not every cipher change. The first visit in a session has nothing to
  compare with.
- Only the page itself is described, not each image or script it loads.

## Tests

`stainless_privacy_unittests --gtest_filter='ConnectionTest.*'` (built with
`./tools/stainless build --native-tests`) covers each line and warning with synthetic certificates,
including downgrades, added roots and cached pages. The browser smoke test checks that a public site is
not reported as using an added root, that managed Incognito and Guest hold back an unencrypted site, and
that only Standard offers to continue past a self-signed certificate.
