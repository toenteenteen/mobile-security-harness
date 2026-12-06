"""Certificate identity parsing across supported apksigner output shapes."""

from __future__ import annotations

import unittest

from harness.artifact import ArtifactError, _signer_certificate_sha256


class SignerCertificateTests(unittest.TestCase):
    def test_numbered_and_sdk_ranged_signers_report_the_same_identity(self) -> None:
        digest = "A" * 64
        output = (
            f"Signer #1 certificate SHA-256 digest: {digest}\n"
            f"Signer (minSdkVersion=28, maxSdkVersion=2147483647) certificate SHA-256 digest: {digest}\n"
            "Signer #1 certificate SHA-1 digest: 00\n"
        )
        self.assertEqual(_signer_certificate_sha256(output), digest.lower())

    def test_dev_release_sdk_range_is_supported(self) -> None:
        digest = "b" * 64
        output = (
            "Signer (minSdkVersion=36 (dev release=true), maxSdkVersion=2147483647) "
            f"certificate SHA-256 digest: {digest}\n"
        )
        self.assertEqual(_signer_certificate_sha256(output), digest)

    def test_scheme_labeled_signer_from_macos_apksigner(self) -> None:
        digest = "8" * 64
        output = (
            "V3.0 Signer: certificate DN: CN=Harness Lab, O=Local Test, C=US\n"
            f"V3.0 Signer: certificate SHA-256 digest: {digest}\n"
            f"V2.0 Signer: certificate SHA-256 digest: {digest}\n"
        )
        self.assertEqual(_signer_certificate_sha256(output), digest)

    def test_malformed_or_missing_signer_digest_is_rejected(self) -> None:
        valid = f"Signer #1 certificate SHA-256 digest: {'c' * 64}\n"
        malformed = f"Signer #2 certificate SHA-256 digest: {'d' * 63}\n"
        with self.assertRaises(ArtifactError):
            _signer_certificate_sha256(valid + malformed)
        with self.assertRaises(ArtifactError):
            _signer_certificate_sha256(valid + "V3.0 Signer: certificate SHA-256 digest " + "d" * 64)
        with self.assertRaises(ArtifactError):
            _signer_certificate_sha256("Source Stamp Signer certificate SHA-256 digest: " + "e" * 64)

    def test_distinct_rotated_signers_require_lineage_review(self) -> None:
        output = (
            f"Signer (minSdkVersion=28, maxSdkVersion=32) certificate SHA-256 digest: {'a' * 64}\n"
            f"Signer (minSdkVersion=33, maxSdkVersion=2147483647) certificate SHA-256 digest: {'b' * 64}\n"
        )
        with self.assertRaisesRegex(ArtifactError, "multiple signer certificate digests"):
            _signer_certificate_sha256(output)


if __name__ == "__main__":
    unittest.main()
