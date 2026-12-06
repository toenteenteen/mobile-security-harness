"""Snapshot trust and loss-aware MASVS import tests."""

import hashlib
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest

from harness.catalog import CatalogError, catalog_diff, sync_catalog


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs" / "catalog.json"
SNAPSHOT = ROOT / "catalog" / "snapshots" / "OWASP_MASVS_v2.1.0.cdx.json"


class CatalogTests(unittest.TestCase):
    def test_pinned_sources_import_without_assessment_verdicts(self):
        result = sync_catalog(CONFIG)
        self.assertEqual(result.counts["categories"], 8)
        self.assertEqual(result.counts["controls"], 24)
        self.assertEqual(result.counts["weaknesses"], 78)
        self.assertEqual(result.counts["mastg_tests"], 200)
        self.assertEqual(result.counts["mastg_legacy_tests"], 92)
        self.assertEqual(result.counts["profiles"], 4)
        self.assertEqual(result.counts["rejected"], 0)
        self.assertEqual(result.counts["ambiguous_relationships"], 4)
        self.assertEqual(result.counts["unmapped_relationships"], 4)
        self.assertGreater(result.counts["unsupported"], 0)
        self.assertEqual(len(result.sources), 3)
        self.assertIn("release_tag_not_rechecked", result.provenance)
        self.assertEqual(result.license, "CC-BY-SA-4.0")
        self.assertEqual(result.source_commit, "8e133d09f4140518ed04cc254b18be9ff4990ffc")
        self.assertEqual({e.identifier for e in result.entries if e.kind == "profile"},
                         {"MAS-L1", "MAS-L2", "MAS-R", "MAS-P"})
        self.assertEqual(sum(e.lifecycle == "placeholder" for e in result.entries), 14)
        summary = result.to_dict()
        self.assertNotIn("entries", summary)
        self.assertNotIn("relationships", summary)
        self.assertLess(len(json.dumps(summary)), 5000)
        details = result.to_dict(details=True)
        self.assertEqual(len(details["entries"]), 406)
        self.assertEqual(len(details["relationships"]), 603)
        self.assertEqual(len(details["unsupported"]), 1333)
        with TemporaryDirectory() as directory:
            exported = result.write_details(Path(directory) / "catalog-details.json")
            self.assertEqual(len(json.loads(exported.read_text(encoding="utf-8"))["entries"]), 406)
        self.assertEqual(catalog_diff(result, result), {
            "added": [], "removed": [], "changed": []
        })

    def _temp_snapshot(self, mutate=None):
        temporary = TemporaryDirectory()
        root = Path(temporary.name)
        (root / "configs").mkdir()
        (root / "catalog").mkdir()
        source = json.loads(CONFIG.read_text(encoding="utf-8"))
        source.pop("additional_sources", None)
        document = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        if mutate:
            mutate(source, document)
        source["source"]["snapshot"] = "catalog/snapshot.json"
        snapshot_bytes = json.dumps(document, ensure_ascii=False).encode("utf-8")
        (root / "catalog" / "snapshot.json").write_bytes(snapshot_bytes)
        source["source"]["sha256"] = hashlib.sha256(snapshot_bytes).hexdigest()
        config_path = root / "configs" / "catalog.json"
        config_path.write_text(json.dumps(source), encoding="utf-8")
        return temporary, config_path

    def test_changed_bytes_fail_checksum(self):
        temporary, config_path = self._temp_snapshot()
        with temporary:
            snapshot = config_path.parent.parent / "catalog" / "snapshot.json"
            snapshot.write_bytes(snapshot.read_bytes() + b" ")
            with self.assertRaisesRegex(CatalogError, "SHA-256"):
                sync_catalog(config_path)

    def test_embedded_version_mismatch_fails(self):
        def mutate(_source, document):
            document["definitions"]["standards"][0]["version"] = "v0.0.0"
        temporary, config_path = self._temp_snapshot(mutate)
        with temporary, self.assertRaisesRegex(CatalogError, "embedded MASVS version"):
            sync_catalog(config_path)

    def test_unsupported_and_rejected_entries_remain_visible(self):
        def mutate(_source, document):
            requirements = document["definitions"]["standards"][0]["requirements"]
            requirements.extend([
                {"identifier": "FOO-1", "title": "Unknown", "bom-ref": "FOO-1"},
                {"identifier": "MASVS-STORAGE-1", "title": "Duplicate", "bom-ref": "MASVS-STORAGE-1"},
                {"identifier": "MASVS-CODE-99", "bom-ref": "MASVS-CODE-99"},
            ])
        temporary, config_path = self._temp_snapshot(mutate)
        with temporary:
            result = sync_catalog(config_path)
        self.assertEqual(result.counts["controls"], 24)
        self.assertEqual(result.counts["unsupported"], 1)
        self.assertEqual(result.counts["rejected"], 2)
        self.assertEqual(result.unsupported[0].raw["identifier"], "FOO-1")

    def test_cross_release_weakness_mapping_keeps_beta_id_and_ambiguity(self):
        result = sync_catalog(CONFIG)
        relations = {r.source_id: r for r in result.relationships
                     if r.relationship == "references_maswe_beta"}
        self.assertEqual(relations["MASTG-TEST-0326"].target_id, "MASWE-0045")
        self.assertEqual(relations["MASTG-TEST-0326"].candidates, ("MASWE-0021",))
        self.assertEqual(relations["MASTG-TEST-0326"].status, "mapped_unique")
        self.assertEqual(relations["MASTG-TEST-0307"].status, "ambiguous")
        self.assertEqual(relations["MASTG-TEST-0307"].candidates,
                         ("MASWE-0007", "MASWE-0009", "MASWE-0010"))
        self.assertEqual(relations["MASTG-TEST-0324"].status, "unmapped")
        self.assertEqual(relations["MASTG-TEST-0324"].candidates, ())

    def test_extension_checksums_and_revision_fail_closed(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "configs").mkdir()
            (root / "catalog" / "snapshots").mkdir(parents=True)
            config = json.loads(CONFIG.read_text(encoding="utf-8"))
            target_config = root / "configs" / "catalog.json"
            target_config.write_text(json.dumps(config), encoding="utf-8")
            for source in [config["source"], *config["additional_sources"]]:
                for key in ("snapshot", "source_snapshot"):
                    if key in source:
                        copyfile(ROOT / source[key], root / source[key])
            mastg_path = root / config["additional_sources"][1]["snapshot"]
            mastg_path.write_bytes(mastg_path.read_bytes() + b" ")
            with self.assertRaisesRegex(CatalogError, "MASTG metadata snapshot SHA-256"):
                sync_catalog(target_config)
            copyfile(ROOT / config["additional_sources"][1]["snapshot"], mastg_path)
            maswe_path = root / config["additional_sources"][0]["source_snapshot"]
            maswe_path.write_bytes(maswe_path.read_bytes() + b" ")
            with self.assertRaisesRegex(CatalogError, "MASWE release YAML SHA-256"):
                sync_catalog(target_config)
            copyfile(ROOT / config["additional_sources"][0]["source_snapshot"], maswe_path)
            config["additional_sources"][0]["commit"] = "0" * 40
            target_config.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(CatalogError, "reviewed pin"):
                sync_catalog(target_config)

    def test_snapshot_path_cannot_escape_project(self):
        temporary, config_path = self._temp_snapshot()
        with temporary:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            config["source"]["snapshot"] = "../../outside.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(CatalogError, "inside the project"):
                sync_catalog(config_path)

    def test_config_cannot_substitute_a_different_commit(self):
        temporary, config_path = self._temp_snapshot()
        with temporary:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            config["source"]["commit"] = "0" * 40
            config_path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(CatalogError, "reviewed pin"):
                sync_catalog(config_path)


if __name__ == "__main__":
    unittest.main()
