"""Build the synthetic Android lab APK with the installed Android SDK.

No Gradle download or global installation is needed. The debug signing key and
final APK are written to ``lab/artifacts`` by default, or to ``--output-dir``.
They must not be committed.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


LAB = Path(__file__).resolve().parent
SOURCE = LAB / "android"
BUILD = LAB / "artifacts"
BUILD_TOOLS_VERSION = "36.0.0"
PLATFORM_API = "36"


def run(args: list[str], *, timeout: int = 120) -> str:
    completed = subprocess.run(
        args,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    if completed.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({completed.returncode}):\n{completed.stdout}")
    return completed.stdout


def sdk_root(value: str | None) -> Path:
    root = value or os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME")
    if not root:
        raise RuntimeError("Set ANDROID_SDK_ROOT or pass --sdk-root; Android SDK is required")
    result = Path(root).expanduser().resolve()
    if not result.is_dir():
        raise RuntimeError(f"Android SDK directory does not exist: {result}")
    return result


def sdk_tool(root: Path, name: str) -> str:
    suffix = ".bat" if name in {"d8", "apksigner"} and os.name == "nt" else ".exe" if os.name == "nt" else ""
    tool = root / "build-tools" / BUILD_TOOLS_VERSION / f"{name}{suffix}"
    if not tool.is_file():
        raise RuntimeError(f"Missing Android build tool {tool}; install build-tools {BUILD_TOOLS_VERSION}")
    return str(tool)


def build(root: Path, output_dir: Path | None = None) -> Path:
    android_jar = root / "platforms" / f"android-{PLATFORM_API}" / "android.jar"
    if not android_jar.is_file():
        raise RuntimeError(f"Missing {android_jar}; install Android platform {PLATFORM_API}")
    javac = shutil.which("javac")
    keytool = shutil.which("keytool")
    if not javac or not keytool:
        raise RuntimeError("Java JDK tools javac and keytool must be on PATH")

    artifacts = (output_dir or BUILD).expanduser().resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    # Java writes to some mounted workspaces can stall. Keep intermediates in
    # a dedicated OS temp directory and only copy the finished APK/key here.
    with tempfile.TemporaryDirectory(prefix="harnesslab-build-") as temporary:
        temp = Path(temporary)
        compiled = temp / "compiled"
        generated = temp / "generated"
        classes = temp / "classes"
        dex = temp / "dex"
        for path in (compiled, generated, classes, dex):
            path.mkdir()
        local_android_jar = temp / "android.jar"
        shutil.copyfile(android_jar, local_android_jar)
        aapt2 = sdk_tool(root, "aapt2")
        run([aapt2, "compile", "--dir", str(SOURCE / "res"), "-o", str(compiled)])
        resources = sorted(str(p) for p in compiled.glob("*.flat"))
        if not resources:
            raise RuntimeError("aapt2 produced no compiled resources")
        unsigned = temp / "unsigned.apk"
        run([
            aapt2, "link", "-o", str(unsigned), "-I", str(local_android_jar),
            "--manifest", str(SOURCE / "AndroidManifest.xml"),
            "--java", str(generated), *resources,
        ])
        java_files = sorted(str(p) for p in generated.rglob("*.java"))
        java_files += sorted(str(p) for p in (SOURCE / "src").rglob("*.java"))
        if not java_files:
            raise RuntimeError("No Java sources found")
        empty_source = temp / "empty-source"
        empty_source.mkdir()
        run([javac, "-J-Xmx512m", "-source", "8", "-target", "8",
             "-encoding", "UTF-8", "-sourcepath", str(empty_source),
             "-classpath", str(local_android_jar), "-d", str(classes),
             *java_files], timeout=180)
        class_files = sorted(str(p) for p in classes.rglob("*.class"))
        run([sdk_tool(root, "d8"), "--lib", str(local_android_jar),
             "--min-api", "26", "--output", str(dex), *class_files], timeout=180)
        dex_file = dex / "classes.dex"
        if not dex_file.is_file():
            raise RuntimeError("d8 produced no classes.dex")
        with zipfile.ZipFile(unsigned, "a") as apk:
            apk.write(dex_file, "classes.dex", compress_type=zipfile.ZIP_STORED)

        aligned = temp / "aligned.apk"
        run([sdk_tool(root, "zipalign"), "-f", "4", str(unsigned), str(aligned)])
        keystore = artifacts / "debug.keystore"
        temp_key = temp / "debug.keystore"
        if keystore.exists():
            shutil.copyfile(keystore, temp_key)
        else:
            run([keytool, "-genkeypair", "-keystore", str(temp_key),
                 "-storetype", "PKCS12", "-alias", "harnesslab", "-keyalg", "RSA",
                 "-keysize", "2048", "-validity", "3650",
                 "-dname", "CN=Harness Lab,O=Local Test,C=US", "-storepass", "changeit",
                 "-keypass", "changeit", "-noprompt"])
            shutil.copyfile(temp_key, keystore)
        signed = temp / "harness-lab.apk"
        run([sdk_tool(root, "apksigner"), "sign", "--ks", str(temp_key),
             "--ks-key-alias", "harnesslab", "--ks-pass", "pass:changeit",
             "--key-pass", "pass:changeit", "--out", str(signed), str(aligned)])
        output = artifacts / "harness-lab.apk"
        shutil.copyfile(signed, output)
    run([sdk_tool(root, "apksigner"), "verify", "--verbose", str(output)])
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-root", help="Android SDK root (defaults to ANDROID_SDK_ROOT)")
    parser.add_argument("--output-dir", type=Path, help="Writable directory for the synthetic APK and test keystore")
    args = parser.parse_args()
    try:
        output = build(sdk_root(args.sdk_root), args.output_dir)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"Build error: {exc}", file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
