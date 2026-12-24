# Official SBOM schemas

Unmodified copies, so that tests can validate generated SBOMs without network access. They are
test fixtures and are not part of a package.

| File | Source | License | SHA-256 |
| --- | --- | --- | --- |
| `spdx-2.3.schema.json` | [spdx/spdx-spec v2.3](https://github.com/spdx/spdx-spec/blob/aadf3b0b8dbbabdb4d880b0fc714255fea436ff7/schemas/spdx-schema.json) | CC-BY-3.0 | `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b` |
| `bom-1.6.schema.json` | [CycloneDX/specification 1.6](https://github.com/CycloneDX/specification/blob/55343ba19dee1785acf1ce9191540d5fd7b590db/schema/bom-1.6.schema.json) | Apache-2.0 | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` |
| `spdx.schema.json` | Same tag, license identifiers | Apache-2.0 | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` |
| `jsf-0.82.schema.json` | Same tag, signature format | Apache-2.0 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

When a generator moves to a newer format version, replace the schema and its row together.
