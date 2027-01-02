# Vault

*From preview.18.* The first version keeps passwords, passkeys, one-time codes, API tokens,
cards, addresses, SSH keys, client certificates and notes, and fills passwords, cards and addresses on websites.

The vault is an encrypted store of its own in your profile. You open it with Touch ID, this Mac's password, or
a passphrase, and it locks by itself. It is optional: browsing works the same without it or while it is locked.

Open it with **Vault** in the three-dot menu or the [command palette](build-macos.md#browser-command-palette), or go to
`stainless://vault` (up to preview.18 only `chrome://vault`). **Lock Vault** is in the same places. Neither has a shortcut until you
[set one](keymaps.md).

## Create it

1. Choose how to unlock it: Touch ID or this Mac's password, a passphrase of at least 12 characters, or both. A
   Mac without a usable Secure Enclave needs the passphrase.
2. Choose the kind of **recovery key**: one key, or [parts](#a-recovery-key-in-parts).
3. Write it down and type the groups of it that the page asks for. Nothing is saved before that.

Keep the recovery key somewhere that is not this Mac. It is the only way in if the Mac is gone and you set no
passphrase. Nobody can reset a vault: **if you lose every way to unlock it, its contents are lost.**

### A recovery key in parts

*From preview.19.* Instead of one key you can get 3 parts, of which any 2 open the vault, or 5 parts, of which any 3
do. Then no single place or person can open it, and you can lose a part.

- Keep each part in another place, or give it to someone you trust. A single part tells nothing about the key.
- Whoever has enough parts **and the vault file** can open the vault. Nobody can take a part back: if you no longer trust
  someone, make a new recovery key.
- Each part says how many are needed. To open the vault, choose **Use the recovery key** and enter enough parts, one
  after another, in any order.
- Parts of different recovery keys do not work together, and the whole key is never shown.

## Use it

- The list shows titles and user names. **Search** finds items by title, user name, website and kind. It never looks
  into passwords, notes or other secrets.
- You can show a password while you type it for a new item. **A saved password is never shown**, also not while you edit
  it: copy it, or let Stainless fill it.
- Opening a note asks for Touch ID or your password every time.
- **Copy** puts a password or token on the clipboard, after Touch ID or your password. It leaves the clipboard after a
  minute, or when you quit Stainless, unless you copied something else since. Universal Clipboard does not send it
  to your other devices, and clipboard managers are asked to skip it. Until then, any program can read it.
- For **one-time codes**, paste the key that a site shows when you set up an authenticator app into the password's
  item. **Copy code** then copies the current code and says how long the site takes it. The key itself is never
  shown again, so keep the site's recovery codes. If the password and the key are in the same vault, somebody who
  opens it has both. Codes that count uses instead of time are not supported. Stainless can also
  [fill in the code on a login page](#one-time-codes-on-websites).
- An **API token** can be shown and copied. Websites you note for it are only a reminder for now.
- A **card** keeps the number, the name and the month it expires. The list shows the last four digits; showing or
  copying the number asks every time. **The security code and the PIN are never saved**, also not from an import.
- An **address** also has a name, company, email and phone. Make one for each side of your life, such as Home and Work.
  Opening one does not ask while the vault is unlocked.
- For an **SSH key**, the vault makes a new Ed25519 key, or imports the file of one that you have. Open it to copy the
  public key. Nothing shows or copies the private key; it leaves the vault only in an encrypted export. [Other
  programs](#ssh-keys-in-other-programs) can sign with it.
- A **client certificate** signs you in to websites that ask for one. Import its `.p12` or `.pfx` file. Nothing shows
  or copies its key. [How websites use it](#client-certificates).
- **Note** shows the note that an item got from an import.
- A password belongs to the websites you list, one per line. Each address counts exactly: `example.com` does not
  cover `login.example.com` or another port. Only HTTPS addresses and this Mac (`localhost`) are possible.
- Leave the password empty while editing an item to keep the saved one.
- The vault locks after 15 minutes without use (you can choose 1 minute to 8 hours, or never), and when the Mac
  sleeps, the screen locks, another user takes over, the profile closes or the vault's own process stops.
- **Delete this vault** also asks, and works while the vault is locked. It cannot be undone.

If the vault file is damaged or a newer Stainless wrote it, the page says so and leaves the file as it is.

## Passwords on websites

While the vault is unlocked, a login form offers its passwords in the same list as Chromium's saved ones. Nothing is
filled until you choose one.

- **Exact address only.** No subdomains, related sites or apps, unlike Chromium's own saved passwords.
- **Inside another site, it asks.** If a page embeds the login form of another site, the list has a row such as "Fill
  user for login.example, inside shop.example". Choosing it asks for Touch ID or your password every time and names both
  sites. There is no row if a page around the form is plain HTTP. A user name field has room for one account; click the
  password field to see all of them.
- **Not after a certificate warning,** and [in Incognito](#in-incognito) only if you turn that on.
- **New passwords go only to the vault** once you have one. If it is locked, saving asks for Touch ID or your
  password first. Without Touch ID, saving is offered only while the vault is unlocked. For plain HTTP sites and
  server prompts it is not offered at all.
- If the vault has the user name already, its password is changed. An old password that is still in Chromium's
  password manager is updated there, until you import it.
- Filling and saving count as use for the lock time. Loading a page does not.

When there is nothing to choose, the list can show a row of the vault instead. No row fills anything:

- **Unlock vault** while it is locked. It asks for Touch ID or your password. If the vault only opens with a
  passphrase, it opens the vault's page. It cannot tell you whether there is a password for the site.
- **Add this site to ...** if you have a password for another address of the same domain, for example
  `login.example.com` on `www.example.com`. Sites that only share a hosting provider do not count. After that, you
  can choose the password there too.
- **Check the address** if the site's name looks like one in your vault, such as `examp1e.com` for `example.com`. The
  check runs on this Mac and also catches a known name inside a longer one. It cannot catch every fake.

In a user name field there is room for only one of them.

The passwords for the site of an open login form are in the browser's memory while the vault is unlocked. The page
gets one only when you choose it. Locking the vault removes them, but not what was already filled.

Chromium's password manager page, its export and **Delete browsing data** do not show or change the vault.

## Addresses on websites

While the vault is unlocked, address forms offer its addresses in the same list as Chromium's saved ones, on any website.
Nothing is filled until you choose one. Private windows do not offer them.

- If both have the same address, you see it once.
- A form that you send with one of them does not make Chromium ask to save it. Other new addresses are still offered to
  Chromium's own list, not to the vault.
- **Save and fill addresses** in Chromium's settings turns off both.
- While the vault is locked, its addresses are not in the list, and the list does not say so.

## An email address for each website

Write a `*` into the email of an address in the vault, such as `*@you.example` or `you+*@mail.example`. Forms then get an
address for the website they are on, such as `shop-example-k7x2qa@you.example`. If one of them gets spam, you know who
passed it on, and can block only that one.

- **Your mail provider must deliver them to you.** That works with a catch-all for your own domain, with alias services
  that make an address when the first mail arrives, and often with a `+`. Send yourself a mail to such an address first.
  Stainless does not contact any provider and cannot block or delete an alias.
- A website and its subdomains always get the same address. Nobody can guess the ending from the name of the website.
- An address with a `+` still shows your real one, and some websites refuse it.
- The ending depends on the item. If you make the item again, or import it from an export, new addresses end differently.
  Your saved passwords keep the old ones, and those still work.

## Cards on websites

While the vault is unlocked, card forms offer its cards in the same list as Chromium's saved ones. Only the last digits
and the logo show.

- Choosing one asks for Touch ID or your password every time. The prompt names the website. Only then is anything filled.
- You type the security code yourself. The vault never has it.
- If both have the same card, you see it once. Paying with it does not make Chromium ask to save it or its security code.
- **Save and fill payment methods** in Chromium's settings turns this off. Private windows never offer the cards.

## Sign in with passkeys

A website that supports passkeys offers to make one. Choose **Stainless vault** in the dialog that opens. Touch ID or
your password confirms it, every time you make or use a passkey.

Choose **Stainless vault, only on this Mac** for a passkey that nothing can copy, not even you. **If you lose or erase
this Mac, that passkey is gone**, so add another way to sign in to the account. The recovery key does not bring it
back, and exports leave it out.

- When you sign in, the dialog lists the vault's passkeys for exactly that site. They are also in the list of the
  user name field, if the site supports it.
- While the vault is locked, the dialog lists **Stainless vault** instead. It does not know whether there is a
  passkey for the site. Choosing it opens the vault and signs in with one prompt.
- If you unlock the vault from a login field, reload the page to see its passkeys in that field.
- If the vault opens only with a passphrase or the recovery key, unlock it before you make or use a passkey.
- The other passkeys are in the vault's file, so the recovery key and an export recover them.
- Remove a passkey on the vault's page. The website is not told: remove it in your account there too.
- A site can see that this browser can keep passkeys, not whether you have one.
- Private windows and Guest do not use the vault.

## SSH keys in other programs

`ssh`, `git` and other programs can sign in with the vault's SSH keys, as with `ssh-agent`. It is off until you turn on
**Answer programs on this Mac** under **Use SSH keys in other programs** in the vault. The page then shows two lines
for `~/.ssh/config`:

```text
Host *
  IdentityAgent "~/Library/Application Support/Stainless/Default/SSH Agent"
```

Copy them from the page, because the folder depends on your profile. `IdentityAgent` replaces the agent of macOS for
those hosts; name single hosts instead of `*` to keep both.

- Stainless has to be open and the vault unlocked. Otherwise the agent has no keys, and does not ask you to unlock it.
- **Every signature asks** for Touch ID or your password and names the key. macOS does not say which program wants it, so
  refuse a question that you did not cause.
- Several programs at once wait for each other.
- Only your macOS user can connect. A program can list the public keys and their comments without a question.
- RSA keys sign with SHA-256 or SHA-512, never SHA-1. Keys cannot be added or removed through the agent.
- Signing with `ssh-keygen -Y sign`, which `git` uses for SSH-signed commits, works too. Give it the public key as a file.

Think before you forward the agent to another computer with `ssh -A`: programs there can ask for signatures too.

## Client certificates

Some company and government websites ask the browser for a certificate instead of a password. While the vault is
unlocked, its certificates are in the same list as those of the macOS keychain.

1. Under **Import a file from another password manager**, choose the `.p12` or `.pfx` file and enter its passphrase.
2. Unlock the vault before you open the website. Choose the certificate when the website asks for one.
3. Confirm with Touch ID or your password. The question names the certificate and the website.

- A browser opens several connections to a website, and each one needs a signature. **Your answer counts for this
  certificate on this website for five minutes,** or until the vault locks. Another website asks again.
- Only certificates that the website accepts and that have not expired are offered. If the vault and the keychain have
  the same one, you see the vault's, which asks before it signs.
- A locked vault offers none and does not ask you to unlock it. Unlock it and load the page again. The vault offers
  none in Incognito.
- Keys can be RSA from 2048 bits, or ECDSA with P-256, P-384 or P-521.
- An export has certificates too, but as a type of its own: CXF has none for them, so only Stainless reads them back.

## Import from another password manager

1. Export your passwords there as **CSV**, or as an unencrypted **CXF** file, FIDO's exchange format.
2. Choose the file under **Import a file from another password manager**. You see what is new, what the vault
   already has and what cannot be imported.
3. Import, then **delete the file and empty the Trash**. It has every password in plain text.

- Titles, sites, user names, passwords, notes and keys for one-time codes are read. Column names of Chromium,
  Firefox, Apple Passwords, Bitwarden, LastPass, KeePassXC and Proton Pass are known; the first row must have them.
- Items without a site are imported too. Those whose only site is plain HTTP or an app are not.
- The file of a private SSH key works too: Ed25519, ECDSA P-256, or RSA from 2048 bits, as `ssh-keygen` writes it or as
  PKCS#8. One with a passphrase is refused. Copy the file, remove the passphrase of the copy with `ssh-keygen -p`, import
  the copy and delete it.
- From CXF, API keys, SSH keys, cards, names and addresses are read too, and custom fields go into the note. The list names what
  cannot be imported.
- Passkeys are read from CXF too. Sign in with one before you remove it from the other password manager.
- Folders, tags and files are not imported, nor custom fields and cards from CSV. Check before you delete anything
  in the other password manager.
- Nothing in the vault is replaced.

## Export and back up

**Export** saves everything in the vault to one encrypted file in your downloads. It asks for Touch ID or your
password, and for a new passphrase of at least 12 characters.

- Only that passphrase opens the file. Touch ID and the recovery key do not. **If you lose it, nobody can open the
  file.**
- **Import a file** reads it back, on any Mac with Stainless. What the vault already has is not added twice. The
  dates of the items are not kept.
- The file does not need Stainless. It is an [age](https://age-encryption.org) file with a CXF file inside, FIDO's
  exchange format as JSON. With the `age` program: `age --decrypt --output vault.json "Stainless vault 2026-01-31.age"`.
  The decrypted file has every password in plain text.

## Import the passwords you have

**Import passwords that Stainless saved** shows what this profile's password manager has, without the passwords:
what is new, what the vault already has and what cannot be imported. **Import** copies the new ones with their notes.

- Nothing in the vault is replaced. If a password changed since the last import, you get a second item.
- Only passwords for forms on HTTPS sites and this Mac can be imported. Those for plain HTTP sites, server prompts
  and Android apps stay where they are.
- Importing deletes nothing. If both have the same user name, the vault's password is offered while it is unlocked.
- **Delete saved passwords that the vault has** removes them from Chromium's password manager, after a second
  question. It only takes those with the same site, user name, password and note as an item in the vault, and checks
  that again right before. It cannot be undone: after that, only the vault has them.

## Check your passwords

**Check passwords** finds passwords of the vault that you should change. It runs only when you press **Check now**.

- **Easy to guess:** short ones, and patterns such as repeated letters, rows of keys and dates. There is no list of
  words, so a common word is only found by the breach check.
- **Used more than once:** another item has the same password. One user name on several addresses of the same
  domain counts as one account.
- **Known from a breach:** only if [breach checks](threat-protection.md#password-breach-checks) are on in the
  password manager's settings; they are off by default. Stainless then sends the first five characters of a hash of
  each password to Have I Been Pwned, and nothing else. The vault's own process compares the answers, so neither
  the passwords nor their full hashes leave it.

If the breach check fails, the page says so instead of showing a clean result. The check does not ask for Touch ID,
because it shows no password.

## Change how it opens

Unlock the vault and open **Ways to unlock**. You can renew or turn off Touch ID, set, change or remove the passphrase,
and make a new recovery key. Each change asks for Touch ID or your password. Touch ID or a passphrase must remain.

A new recovery key is one key or [parts](#a-recovery-key-in-parts), as you choose, and replaces the old one. It counts
only after you typed the groups that the page asks for. If you cancel, the vault locks and the old
key stays valid.

Every change makes a new key for the whole vault. An old copy of the vault file, for example in a backup, still opens
with the old secret. If someone may have both, change what you kept in the vault too.

After you opened the vault on another Mac with the recovery key, choose **Renew for this Mac** to use Touch ID there.

## What it protects

Everything in the vault, including the titles, is encrypted in the file `Stainless Vault` in the profile's folder.
While it is locked, someone with that file sees only that a vault exists, how many items it has, their rough
sizes and when it changed. Unlocked, the keys are in a separate, sandboxed process without access to files or
the network.

It does **not** protect from a program that runs under your macOS account: it could imitate Stainless or read its
memory while the vault is open. Previews are not signed with an Apple Developer ID, so macOS cannot tell a changed
copy apart. The [threat model](vault-design.md#threat-model) lists every case.

The [audit log](audit-log.md) of the installed app records that a vault was created, deleted or opens in another way,
and each import and export. It never records which item you used.

## In Incognito

Incognito windows do not use the vault. To change that, open `stainless://vault` in a normal window, unlock it and turn on
**Fill in Incognito windows too**. Incognito windows of this profile can then fill its passwords, one-time codes, cards
and addresses, and sign in with its passkeys.

- Nothing is filled before you choose it, and the prompts are the same as in a normal window.
- Incognito never changes the vault. It does not offer to save a password, to make a passkey or to add a site to an
  item.
- **Signing in tells the site who you are,** also in Incognito.
- The vault is one for all windows of the profile. If you unlock it in Incognito, it is open in the normal windows too.
- Client certificates are not offered in Incognito.

## Where it is not available

Managed Incognito, Guest and the Relay profile have no vault. Passwords you saved before are still in Chromium's password
manager. The vault reads them only when you open the import.

## Backups and other Macs

A profile backup, also an [encrypted one](profile-isolation.md#encrypted-backup-files), contains the vault as it is, encrypted. On another Mac, Touch ID does not open it, because its key
stays in the Secure Enclave of the Mac that made it. Use the passphrase or the recovery key there.

## One-time codes on websites

Click the field for the code. If an item of the unlocked vault has a key for codes and lists exactly this address, the
list offers **Fill one-time code** with its user name. The code is made when you choose it, not before, and the page gets
nothing until then. Pages with one box for each digit are filled at once. If the vault is locked, the list offers to
unlock it; click the field again afterwards.

- You are not asked before a code is filled on the site's own page, as for its password.
- Fields inside a frame are not offered a code, because another site could show the frame to trick you.
- Stainless finds the field by the page's own mark (`autocomplete="one-time-code"`) or by names such as "OTP", "2FA" or
  "verification code". It does this on your Mac.
- If a site takes the code too late, clear the field or click it again for the next one.

## Not there yet

- Checkup in the password manager looks only at Chromium's own passwords, and the vault's check only at its own. A
  password that is in both is not reported as used twice.
- One-time codes for a field inside a frame, or for a field that Stainless does not recognize, are copied by hand.
- A finished sync between devices. It is in preview.19 as an [experiment](sync-design.md#the-vault), without a review by
  someone outside the project.
- Handles for agents. They wait until Stainless has agents.
- Signing Stainless with an Apple Developer ID, which would make attacks by other programs on this Mac harder. To be
  decided before a stable release.
