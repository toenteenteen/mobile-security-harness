"""Observed APK identity and installed-package verification."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import zipfile


class ArtifactError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sdk_root() -> Path:
    raw = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if not raw:
        raise ArtifactError("ANDROID_SDK_ROOT or ANDROID_HOME must point to the Android SDK")
    root = Path(raw)
    if not root.is_dir():
        raise ArtifactError(f"Android SDK directory does not exist: {root}")
    return root


def sdk_tool(name: str) -> Path:
    root = sdk_root()
    tools = root / "build-tools"
    if not tools.is_dir():
        raise ArtifactError(f"Android build-tools are missing under {root}")
    candidates = sorted(tools.iterdir(), key=lambda p: tuple(int(v) for v in re.findall(r"\d+", p.name)), reverse=True)
    suffixes = (".exe", ".bat", ".cmd") if os.name == "nt" else ("",)
    for folder in candidates:
        for suffix in suffixes:
            candidate = folder / (name + suffix)
            if candidate.is_file():
                return candidate
    raise ArtifactError(f"{name} not found in installed Android build-tools")


def _run(args: list[str], *, timeout: int = 30) -> str:
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ArtifactError(f"Tool invocation failed: {args[0]}: {exc}") from exc
    if result.returncode:
        raise ArtifactError(f"{Path(args[0]).name} exited {result.returncode}: {(result.stderr or result.stdout)[:1000]}")
    return result.stdout + result.stderr


_SIGNER_CERT_SHA256 = re.compile(
    r"(?:Signer (?:#\d+|\(minSdkVersion=[^\r\n]+, maxSdkVersion=\d+\)) "
    r"|V\d+(?:\.\d+)? Signer: )"
    r"certificate SHA-256 digest: ([0-9a-fA-F]{64})"
)


def _signer_certificate_sha256(signature_output: str) -> str:
    """Read one unambiguous app signer digest from successful apksigner output.

    apksigner can name a signer by its signature scheme or min/max SDK range
    instead of ``#1``. A single identity cannot represent multiple different
    signer certificates, so such APKs need an explicit lineage-aware adapter.
    """
    digests: set[str] = set()
    for line in signature_output.splitlines():
        line = line.strip()
        if ("certificate SHA-256 digest" not in line or
                not re.match(r"^(?:Signer |V\d+(?:\.\d+)? Signer:)", line)):
            continue
        match = _SIGNER_CERT_SHA256.fullmatch(line)
        if not match:
            raise ArtifactError("apksigner returned a malformed signer certificate digest")
        digests.add(match.group(1).lower())
    if not digests:
        raise ArtifactError("apksigner verified the APK but returned no signer certificate digest")
    if len(digests) != 1:
        raise ArtifactError("APK has multiple signer certificate digests; signing lineage needs explicit review")
    return next(iter(digests))


@dataclass(frozen=True)
class ArtifactIdentity:
    path: str
    sha256: str
    package_id: str
    version_code: str | None
    version_name: str | None
    min_sdk: str | None
    target_sdk: str | None
    signer_sha256: str | None
    signature_verified: bool
    aapt2_version: str
    apksigner_version: str
    format: str = "APK"
    source_commit: str | None = None
    ci_attestation: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _zip_safety(path: Path) -> None:
    if path.suffix.lower() != ".apk":
        raise ArtifactError("Only a single .apk is supported; split APK sets, AAB and APKS need a separate adapter")
    if path.stat().st_size > 512 * 1024 * 1024:
        raise ArtifactError("APK exceeds the 512 MiB inspection limit")
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > 20000:
                raise ArtifactError("APK has too many ZIP entries")
            if sum(info.file_size for info in infos) > 2 * 1024 * 1024 * 1024:
                raise ArtifactError("APK uncompressed contents exceed 2 GiB")
            for info in infos:
                parts = PurePosixPath(info.filename).parts
                if info.filename.startswith("/") or ".." in parts or "\\" in info.filename:
                    raise ArtifactError(f"Unsafe ZIP entry: {info.filename[:80]}")
                if info.compress_size and info.file_size / info.compress_size > 1000:
                    raise ArtifactError("APK contains an extreme compression ratio")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ArtifactError(f"Invalid APK ZIP: {exc}") from exc


def inspect_apk(path: str | Path) -> ArtifactIdentity:
    apk = Path(path).resolve()
    if not apk.is_file():
        raise ArtifactError(f"APK not found: {apk}")
    _zip_safety(apk)
    initial_sha256 = sha256_file(apk)
    aapt = sdk_tool("aapt2")
    signer = sdk_tool("apksigner")
    badging = _run([str(aapt), "dump", "badging", str(apk)])
    pkg = re.search(r"^package: name='([^']+)'(?: versionCode='([^']*)')?(?: versionName='([^']*)')?", badging, re.M)
    if not pkg:
        raise ArtifactError("aapt2 did not report a package name")
    min_sdk = re.search(r"^(?:minSdkVersion|sdkVersion):'([^']+)'", badging, re.M)
    target_sdk = re.search(r"^targetSdkVersion:'([^']+)'", badging, re.M)
    signature = _run([str(signer), "verify", "--print-certs", str(apk)])
    signer_sha256 = _signer_certificate_sha256(signature)
    final_sha256 = sha256_file(apk)
    if final_sha256 != initial_sha256:
        raise ArtifactError("APK bytes changed during identity and signature inspection")
    return ArtifactIdentity(
        path=str(apk),
        sha256=final_sha256,
        package_id=pkg.group(1),
        version_code=pkg.group(2),
        version_name=pkg.group(3),
        min_sdk=min_sdk.group(1) if min_sdk else None,
        target_sdk=target_sdk.group(1) if target_sdk else None,
        signer_sha256=signer_sha256,
        signature_verified=True,
        aapt2_version=_run([str(aapt), "version"]).strip().splitlines()[0],
        apksigner_version=_run([str(signer), "version"]).strip().splitlines()[0],
    )


def compare_artifacts(full: ArtifactIdentity, no_protection: ArtifactIdentity, declared: dict | None = None) -> dict:
    """Describe observed differences; equivalence is never inferred from versions alone."""
    fields = ("package_id", "version_code", "version_name", "min_sdk", "target_sdk", "signer_sha256", "sha256")
    differences = {field: {"full": getattr(full, field), "no_protection": getattr(no_protection, field)}
                   for field in fields if getattr(full, field) != getattr(no_protection, field)}
    declared = declared or {}
    declared_mismatches = sorted(
        field for field, expected in declared.items()
        if field not in differences or expected != differences[field]
    )
    unexpected = sorted((set(differences) - set(declared)) | set(declared_mismatches))
    return {
        "observed_differences": differences,
        "declared_differences": declared,
        "unexpected_fields": unexpected,
        "generalization_blocked": True,
        "warning": "Metadata and declared differences cannot establish code equivalence or verified CI provenance",
    }


def verify_installed_apk(adb_executable: str, serial: str, package_id: str, artifact: ArtifactIdentity) -> dict:
    """Compare the installed base APK bytes when the selected device permits pulling them."""
    args = [adb_executable, "-s", serial]
    paths = _run(args + ["shell", "pm", "path", package_id])
    entries = [line.partition(":")[2].strip() for line in paths.splitlines() if line.startswith("package:")]
    if len(entries) != 1:
        return {"verified": False, "reason": "Installed package is missing or has a split set that this adapter cannot verify", "paths": entries}
    with tempfile.TemporaryDirectory(prefix="harness-installed-") as tmp:
        destination = Path(tmp) / "base.apk"
        try:
            _run(args + ["pull", entries[0], str(destination)], timeout=90)
        except ArtifactError as exc:
            return {"verified": False, "reason": f"Could not read installed APK: {exc}"}
        observed = sha256_file(destination)
    return {"verified": observed == artifact.sha256, "observed_sha256": observed, "expected_sha256": artifact.sha256,
            "reason": "byte-for-byte base APK match" if observed == artifact.sha256 else "installed APK differs from selected artifact"}
