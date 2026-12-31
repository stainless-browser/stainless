# Check the vault in real windows

Automated tests cannot answer a Touch ID prompt or use a real website, so a person checks these. Allow about
20 minutes. Use an installed [preview](install-macos.md) with a **new vault, test accounts and made-up data**.

Each row is independent after the first. If one fails, write down its number, what you saw and the version from
**About Stainless**, and [open an issue](https://github.com/stainless-browser/stainless/issues/new). Never attach a
password, a recovery key or a screenshot that shows one.

## Passwords

| # | Do | Expect |
| --- | --- | --- |
| 1 | Create a vault with Touch ID at `stainless://vault` (up to preview.18: `chrome://vault`), lock it and unlock it | Unlocking asks once, and the prompt names Stainless |
| 2 | Sign in to a website with a test account and accept the offer to save | The password is in the vault, not in Password Manager |
| 3 | Sign out, go back and click the user name field | The account is offered. Choosing it fills both fields |
| 4 | Lock the vault and click the field again | **Unlock vault** is offered, and after the prompt the account |
| 5 | Import a CSV file with made-up passwords | A preview first. Nothing is saved before you agree |
| 5a | From preview.20: add a password by hand and press **Show password** while typing it. Save, then open it again | It is shown and can be hidden again. The saved password is never shown, only copied |
| 5b | From preview.20: type a part of a user name or website into **Search** | Only the matching items stay in the list |
| 6 | Copy a password and wait one minute | A prompt before copying. Afterwards the clipboard is empty |
| 6a | From preview.19: add a key for one-time codes to the test account, sign in and click the code field | **Fill one-time code** is offered. Choosing it fills the current code |
| 6b | From preview.19: open the login page in Incognito. Then turn on **Fill in Incognito windows too** in the vault and open it again | At first the vault offers nothing. Afterwards it offers the account, and does not offer to save |
| 6c | From preview.19: under **Ways to unlock**, choose **3 parts, any 2 open the vault** and make a new recovery key. Type the groups back, lock the vault and open it with two of the parts | One prompt. The old recovery key no longer opens the vault, a single part does not either, and two do |

## Passkeys

| # | Do | Expect |
| --- | --- | --- |
| 7 | Create a passkey on a test site such as [webauthn.io](https://webauthn.io), in the vault | One prompt, which names the site |
| 8 | Sign in with it | One prompt, and the site accepts it |
| 9 | Repeat both with a passkey that is only on this Mac | The same |

## Cards and addresses

| # | Do | Expect |
| --- | --- | --- |
| 10 | Save the test card `4242 4242 4242 4242` and click the card field of a test checkout. Do not pay | Only the last digits are shown. A prompt names the site, then the card is filled |
| 11 | Save a made-up address and fill it into a form | It is filled without a prompt |

## SSH

| # | Do | Expect |
| --- | --- | --- |
| 12 | Make a key in the vault, add its public key to a test server or account and turn on **Answer programs on this Mac**, under **Use SSH keys in other programs**. Follow [the setup](vault.md#ssh-keys-in-other-programs) | `ssh` or `git fetch` asks once for each signature, and the prompt names the key |
| 13 | Press **Cancel** in that prompt | `ssh` reports that the key was refused. Stainless keeps working |

## Locking

| # | Do | Expect |
| --- | --- | --- |
| 14 | Unlock the vault, then lock the screen and come back | The vault is locked |
| 15 | Unlock it, then let the Mac sleep and wake it | The vault is locked |

## Two Macs

From preview.19 that sync the vault. Use throwaway profiles with made-up items, and a
[sync server](sync-server.md) of your own.

| # | Do | Expect |
| --- | --- | --- |
| 16 | Let two Macs sync with each other at `stainless://sync`, and make a vault with a few items on each | **Sync this vault** appears on both vault pages, turned off |
| 17 | Turn it on on the first Mac, then on the second | One prompt each. The second says that it waits, and the first asks about it by name |
| 18 | Choose **Let in** on the first Mac, then **Share with it** on the second | One prompt each, which names the other Mac. Then both vaults have the items of both, and identical ones only once |
| 19 | Change an item on one Mac and delete another | Both changes arrive while the vaults are open |
| 19a | Turn off Wi-Fi on one Mac, change the password of the same item on both, and turn Wi-Fi on again | Both use the later password. **Changed on two devices** lists the other one, and **Keep both** makes it an item of its own |
| 19b | Open **Deleted items** and restore one | It comes back on both Macs |
| 20 | Turn it off on one Mac | The items stay on both, and later changes no longer arrive |
| 21 | With sync of the vault on, close both. In a new profile, open `stainless://sync` and choose **Bring it back** with the recovery key of sync | The bookmarks come back, and this is the only device. The vault's items are not there |
| 22 | Make a vault there, turn on **Sync this vault**, and enter the recovery key of one of the two vaults | One prompt when turning it on. The page asks for the key, and then the items of both vaults appear |
