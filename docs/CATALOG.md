# OWASP standards catalog

`harness.catalog.sync_catalog("configs/catalog.json")` loads three pinned OWASP releases from local snapshots. It returns `CatalogReport` with `entries`, `sources`, `relationships`, `rejected` (also exposed as `unparsed`), `unsupported`, and `counts`. The default `to_dict()` is a concise CLI summary of counts, provenance, relation statuses, and issue reasons. Use `to_dict(details=True)` or `write_details(path)` to get the complete report, including raw records and every relationship. Importing a standard or test reference **does not assess an app, make a test runnable, select a profile, or establish control-level PASS**.

CLI users can run `python -B -m harness catalog sync --config configs/catalog.json --details-file catalog-details.json` to write that complete report to an existing directory.

| Source | Official pin | Local source and checksum |
| --- | --- | --- |
| [MASVS v2.1.0 CycloneDX release](https://github.com/OWASP/masvs/releases/tag/v2.1.0) | Annotated tag `1de2913fe799137ac4695eabaae633da693070cd` → commit `8e133d09f4140518ed04cc254b18be9ff4990ffc` | `catalog/snapshots/OWASP_MASVS_v2.1.0.cdx.json`, SHA-256 `abedfcdf6cbd38ffa30a2ae6fc9f98ad7cddff59f0ad35932117559a2a27e0ae` |
| [MASWE v1.0.0 YAML release](https://github.com/OWASP/maswe/releases/tag/v1.0.0) | Commit `308b82b4bbe29166934fb5a621b40471cfea61db`, root tree `d27f36dc07b669261e5ca7ef7b555c7c448fb2a6` | Bundled official YAML SHA-256 `55288b0ff60003691a877a693f28f07455a5352d5c0f9163b434b5a9e4b563d7`; normalized JSON SHA-256 `702d6be7530811968d5ae404d08f6269f6bdff3cfea212094d0f6bbc50904e47` |
| [MASTG v2.0.0 release](https://github.com/OWASP/mastg/releases/tag/v2.0.0) | Commit `990472dbcffe126f5556045d60270c4ffdfdde72`, root tree `ed5ddbfd4d50ee95c693fc7588792a20c3286819` | Metadata JSON SHA-256 `9a03915d99edbc8781639180bf644a7a27bae8cf92965cee979b5842176c74c7`; retrieved source archive SHA-256 `63afcd62310c8cb62b29877753f6fe977619d9a9bf55a802b1983e3b568609a0` |

The [manifest](../catalog/manifest.json) records sizes, URLs, attribution, and extraction details. All three OWASP repositories declare `CC-BY-SA-4.0`; retain OWASP attribution and share-alike terms when distributing the snapshots or derivatives.

## What is imported

The pinned snapshots yield 8 MASVS categories, 24 MASVS controls, 78 stable MASWE weaknesses, 200 MASTG v2 test metadata records, 92 legacy MASTG test metadata records, and 4 testing profile definitions (`MAS-L1`, `MAS-L2`, `MAS-R`, `MAS-P`). The MASTG snapshot contains the exact YAML front matter of each selected Markdown test file, its source path and Git blob ID, and the full [profile document](https://github.com/OWASP/mastg/blob/v2.0.0/Document/0x03b-Testing-Profiles.md). The 62 MB full MASTG source archive is not bundled. During snapshot generation, all 292 selected test file blob IDs and the profile document blob ID matched the official pinned Git tree.

The importer models 603 source relationships: MASWE→MASVS control mappings, MASTG v2→MASWE beta weakness references, and legacy MASTG control and `covered_by` references. It preserves each entry's source fields in `raw`. The current snapshot has **0 rejected/unparsed records**, **4 ambiguous** and **4 unmapped** cross-release weakness references. It also reports **1,333 unsupported source fields** retained in `raw`, including threat, attack, CWE, API, knowledge, and best-practice metadata that this narrow catalog has not interpreted. Unsupported means unmodeled metadata, not a failed security test.

## Cross-release weakness IDs

MASTG v2.0.0 was released before [MASWE v1.0.0 renumbered and consolidated its weaknesses](https://github.com/OWASP/maswe/releases/tag/v1.0.0). A MASTG `weakness: MASWE-0045` field therefore names a **beta-era** ID, while stable `MASWE-0045` means a different weakness. The importer keeps that original target and reads only the official MASWE `mappings.maswe-beta` migration table for stable candidates. For example, `MASTG-TEST-0326` references beta `MASWE-0045` and has stable candidate `MASWE-0021` with `mapped_unique` status. `MASTG-TEST-0307` references beta `MASWE-0012` with three candidates (`ambiguous`), and `MASTG-TEST-0324` references beta `MASWE-0097` with no candidate (`unmapped`). Even `mapped_unique` is a versioned catalog relationship, not evidence that a test was executed or a weakness found.

Profiles in MASWE and MASTG metadata are imported as declared assignments. The [OWASP profile guidance](https://mas.owasp.org/Profiles/) says profile selection depends on the app's threat model and context; an imported profile assignment does not automatically make a test applicable to a target app.

## Provenance and verification

Offline import checks every bundled snapshot SHA-256, embedded release/commit metadata, MASWE release YAML checksum, profile document checksum, ID and record shapes, and mapped MASVS control targets. The normalized MASWE JSON is a checked derivative of the bundled official YAML; runtime parsing does not depend on PyYAML. The MASTG metadata snapshot is a checked extraction from its pinned source archive. A local checksum identifies reviewed bytes but is not independent proof of upstream authenticity.

`sync_catalog("configs/catalog.json", verify_online=True)` additionally checks the official MASVS tag and release asset bytes, the MASWE tag/root tree and release YAML bytes, and the MASTG tag/root tree plus Git blob IDs for the selected files. The MASTG online check verifies source revision and blob IDs; it does **not** redownload all Markdown bodies or independently reparse every front matter. Each `sources[*].provenance` states the exact verification level. A source mismatch fails closed.

Use `catalog_diff(baseline, current)` to compare imported source records by ID and raw metadata. It reports added, removed, and changed IDs without turning catalog changes into application findings.

## Separate lab applicability plan

The [versioned synthetic lab plan](../configs/lab-applicability.example.json) uses the catalog through `harness.applicability.plan_lab_applicability(plan_path, catalog_config_path)`. Its source pins must match all three imported versions, commits and snapshot hashes. It declares a local logging feature, question, registered organization test, source-context references, and a required runtime evidence specification. Only `MASWE-0005` and `MASVS-STORAGE-2` have explicit **partial-topic, unverified** links. The local logcat check is not asserted to implement `MASTG-TEST-0203` or any other official MASTG test.

The planning output lists every imported obligation with a mapping status. All 394 controls, weaknesses, and test metadata records retain `UNKNOWN` applicability and `NOT_ASSESSED` status; 392 have no explicit link. Categories and profile definitions are separate reference entries. JSON review labels are unverified declarations, and no runtime evidence ID is attached. See [coverage and assessment status](COVERAGE.md) for the distinction between this mapping view and the existing lab execution units.
