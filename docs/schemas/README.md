# File format schemas

*Current source.* [JSON Schema 2020-12](https://json-schema.org/draft/2020-12) files for the formats
that Stainless reads or writes, so that other tools can create and check them.

| Format | Schema | Conformance cases | Guide |
| --- | --- | --- | --- |
| Audit bundle, `manifest.json` | [`audit-bundle-v1`](audit-bundle-v1.schema.json) | [cases](../../tests/fixtures/public-formats/audit-bundle-v1.json) | [Audit log](../audit-log.md#bundles) |
| Audit event, one line of `events.jsonl` in a bundle | [`audit-event-v1`](audit-event-v1.schema.json) | [cases](../../tests/fixtures/public-formats/audit-event-v1.json) | [Audit log](../audit-log.md#event-format) |
| Keyboard shortcuts | [`keymap-v1`](keymap-v1.schema.json) | [cases](../../tests/fixtures/public-formats/keymap-v1.json) | [Portable keymaps](../keymaps.md#version-1-json-format) |
| Browser settings | [`settings-v1`](settings-v1.schema.json) | [cases](../../tests/fixtures/public-formats/settings-v1.json) | [Settings transfer](../settings-transfer.md#version-1-format) |
| Update feed, `stainless-preview.json` | [`update-feed-v1`](update-feed-v1.schema.json) | [cases](../../tests/fixtures/public-formats/update-feed-v1.json) | [Update mirrors](../update-mirrors.md#run-a-mirror) |

Each case file has three groups: `valid`, `invalid`, and `rejected_only_by_the_app` for documents
that match the schema but that Stainless still refuses.

## What a schema cannot check

- **All:** file size limits, and JSON that is not strict, such as comments or repeated object keys.
  Write whole numbers without a fraction: JSON Schema accepts `18.0` as an integer, the browser
  does not.
- **Audit event:** its hash, its place in the chain, key order and spacing.
- **Audit bundle:** signatures, hashes, and whether the listed evidence is what the events name.
- **Keymap:** a combination outside Command with a letter or digit works only if it is that
  action's native default. Conflicts with other shortcuts, macOS and extensions depend on the Mac.
- **Settings:** a value fixed by policy or an extension.
- **Update feed:** the tag and payload name must match the version, and the payload must match its
  size and SHA-256. This file is not signed, so a valid feed is not
  proof of who published it.

## Compatibility

Stainless is a preview, and these formats are not declared stable.

- The version number changes when an existing entry changes meaning or is removed, or when the
  structure changes. Stainless rejects versions it does not know.
- A version can gain keymap actions, settings or setting values. Files written before that stay
  valid. An older preview rejects a file that names something it does not know, without
  applying any of it; remove that record to import the rest.
- The update feed does not gain fields within a version, because installed updaters reject unknown
  ones.

## Checks

`tools/xtask/src/public_formats.rs` runs with `./tools/stainless test`. It checks the schemas against
the cases and the guides' examples, compares the actions, settings, values and ranges with the
browser source in `chromium/patches`, and runs the audit and update-feed cases through the updater's own
validation. The keymap and settings cases do not run through the browser's parser.
