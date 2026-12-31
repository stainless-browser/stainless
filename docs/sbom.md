# Software bills of materials

*Published from 0.1.0-preview.14; earlier previews have no SBOM.*

Every package carries two SBOMs with the same content, both listed in `SHA256SUMS`:

| File | Format |
| --- | --- |
| `stainless-sbom.spdx.json` | [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/) JSON |
| `stainless-sbom.cdx.json` | [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) JSON |

## What they list

| Component | Version | Hash or revision | Taken from |
| --- | --- | --- | --- |
| Chromium | Mac Stable version | Full Git revision | `stainless-build.json` (`source.chromium`) |
| Chromium's resolved dependencies | Git revision, CIPD instance or storage object name | The same | `stainless-build.json` (`resolved_dependencies`, from `gclient revinfo --actual`) |
| Stainless patches | Product revision | SHA-256 of the patch file | `stainless-build.json` (`patches`) |
| Rust crates | Crate version | SHA-256 of the `.crate` | The packaged `Cargo.lock` |
| Local-service sources and vendored headers | Version and revision | SHA-256 of the archive or file | `chromium/services-inputs.json` |
| Ad and tracker lists | List version | SHA-256 of the unmodified list | `stainless-build.json` (`filter_lists`) |
| Tor's program and the sources of what it contains | Version | SHA-256 of the archive | `stainless-build.json` (`tor`) |

Inputs that only build the browser are marked: `BUILD_TOOL_OF` in SPDX, `"scope": "excluded"`
in CycloneDX. Licenses are recorded where the inputs state one. Rust crate licenses are not
in `Cargo.lock`; read them in the packaged Rust notices.

## Check them

```sh
shasum -a 256 -c SHA256SUMS
jq -r '.packages[] | [.name, .versionInfo] | @tsv' stainless-sbom.spdx.json
jq -r '.components[] | [.name, .version, .hashes[0].content // ""] | @tsv' stainless-sbom.cdx.json
```

The documents are a pure function of the package's `stainless-build.json` and `Cargo.lock`,
the tagged source's `chromium/services-inputs.json` and the tagged commit's time. `package`
writes them without network access. The test
suite validates both documents against the official SPDX 2.3 and CycloneDX 1.6 JSON schemas,
offline, from [unmodified copies](../tests/fixtures/sbom-schemas/README.md). `publish` and release CI's `verify-release` regenerate
them and refuse a package whose SBOMs are missing, unlisted in `SHA256SUMS` or different by a
single byte, or whose `Cargo.lock` is not the one the build manifest recorded.

## What they do not prove

- They are unsigned. Like the checksums, they come from the release host, so they describe
  what the build host recorded, not an independently authenticated build
  (an [update signature](update-signing.md) covers the update ZIP, not these files).
- They are not SLSA provenance, an attestation or evidence of a reproducible build.
- `Cargo.lock` covers the whole workspace, so it also lists crates used only by build and
  release tooling.
- Chromium's own bundled third-party code is identified by Chromium's revision and its
  resolved dependencies, not listed file by file. `CHROMIUM-NOTICES.html` has its licenses.
- Resolved dependencies are everything Chromium's `DEPS` checks out for a Mac build,
  including test data and build tools. The SBOM does not say which of them reach the app.
- Optional local model packs are downloaded after consent and are not part of a package.
- An SBOM lists components. It does not say whether one is vulnerable; `cargo audit`, the
  local-service advisory checks and the Chromium monitor do that.

## Try the generator on a published package

```sh
gh release download stainless-preview-vVERSION --dir /tmp/package \
  --pattern stainless-build.json --pattern Cargo.lock
STAINLESS_SBOM_PACKAGE=/tmp/package STAINLESS_SBOM_OUTPUT=/tmp/package \
  cargo test --locked -p xtask published_package -- --ignored --nocapture
```

This opt-in test validates both documents and writes them beside the inputs. They use the current source's
local-service inputs and a fixed time, so they are not that release's SBOMs.
