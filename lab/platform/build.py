"""Build two separately signed synthetic Android IPC lab APKs with local SDK tools.

APKs and test keystores go to ``lab/platform/artifacts`` by default, or to
``--output-dir``. They must not be committed.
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


ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"
BUILD_TOOLS_VERSION = "36.0.0"
PLATFORM_API = "36"
APPS = {
    "provider": ("provider-lab.apk", "provider.keystore", "providerlab"),
    "helper": ("helper-probe.apk", "helper.keystore", "helperprobe"),
}


def run(args: list[str], *, timeout: int = 180) -> str:
    result = subprocess.run(
        args, check=False, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
    )
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode}:\n{result.stdout}")
    return result.stdout


def sdk_root(value: str | None) -> Path:
    name = value or os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME")
    if not name:
        raise RuntimeError("Set ANDROID_SDK_ROOT or pass --sdk-root")
    path = Path(name).expanduser().resolve()
    if not path.is_dir():
        raise RuntimeError(f"Android SDK not found: {path}")
    return path


def tool(root: Path, name: str) -> str:
    suffix = ".bat" if os.name == "nt" and name in {"d8", "apksigner"} else ".exe" if os.name == "nt" else ""
    path = root / "build-tools" / BUILD_TOOLS_VERSION / f"{name}{suffix}"
    if not path.is_file():
        raise RuntimeError(f"Missing {path}; install Android build-tools {BUILD_TOOLS_VERSION}")
    return str(path)


def build_app(sdk: Path, app: str, output_dir: Path | None = None) -> Path:
    output_name, key_name, key_alias = APPS[app]
    source = ROOT / app
    android_jar = sdk / "platforms" / f"android-{PLATFORM_API}" / "android.jar"
    if not android_jar.is_file():
        raise RuntimeError(f"Missing {android_jar}; install Android platform {PLATFORM_API}")
    javac = shutil.which("javac")
    keytool = shutil.which("keytool")
    if not javac or not keytool:
        raise RuntimeError("Java JDK tools javac and keytool must be on PATH")
    artifacts = (output_dir or ARTIFACTS).expanduser().resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"harness-{app}-") as temporary:
        temp = Path(temporary)
        compiled, generated, classes, dex = (
            temp / "compiled", temp / "generated", temp / "classes", temp / "dex"
        )
        for path in (compiled, generated, classes, dex, temp / "empty-source"):
            path.mkdir()
        local_jar = temp / "android.jar"
        shutil.copyfile(android_jar, local_jar)
        aapt2 = tool(sdk, "aapt2")
        run([aapt2, "compile", "--dir", str(source / "res"), "-o", str(compiled)])
        resources = sorted(str(path) for path in compiled.glob("*.flat"))
        if not resources:
            raise RuntimeError(f"No compiled resources for {app}")
        unsigned = temp / "unsigned.apk"
        run([aapt2, "link", "-o", str(unsigned), "-I", str(local_jar),
             "--manifest", str(source / "AndroidManifest.xml"),
             "--java", str(generated), *resources])
        java_files = sorted(str(path) for path in generated.rglob("*.java"))
        java_files += sorted(str(path) for path in (source / "src").rglob("*.java"))
        if not java_files:
            raise RuntimeError(f"No Java source for {app}")
        run([javac, "-J-Xmx512m", "-source", "8", "-target", "8", "-encoding", "UTF-8",
             "-sourcepath", str(temp / "empty-source"), "-classpath", str(local_jar),
             "-d", str(classes), *java_files])
        class_files = sorted(str(path) for path in classes.rglob("*.class"))
        run([tool(sdk, "d8"), "--lib", str(local_jar), "--min-api", "26",
             "--output", str(dex), *class_files])
        dex_file = dex / "classes.dex"
        if not dex_file.is_file():
            raise RuntimeError(f"d8 produced no classes.dex for {app}")
        with zipfile.ZipFile(unsigned, "a") as archive:
            archive.write(dex_file, "classes.dex", compress_type=zipfile.ZIP_STORED)
        aligned = temp / "aligned.apk"
        run([tool(sdk, "zipalign"), "-f", "4", str(unsigned), str(aligned)])

        key_file = artifacts / key_name
        temp_key = temp / key_name
        if key_file.exists():
            shutil.copyfile(key_file, temp_key)
        else:
            run([keytool, "-genkeypair", "-keystore", str(temp_key),
                 "-storetype", "PKCS12", "-alias", key_alias,
                 "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
                 "-dname", f"CN=Harness {app.title()} Lab,O=Local Test,C=US",
                 "-storepass", "changeit", "-keypass", "changeit", "-noprompt"])
            shutil.copyfile(temp_key, key_file)
        signed = temp / output_name
        run([tool(sdk, "apksigner"), "sign", "--ks", str(temp_key),
             "--ks-key-alias", key_alias, "--ks-pass", "pass:changeit",
             "--key-pass", "pass:changeit", "--out", str(signed), str(aligned)])
        run([tool(sdk, "apksigner"), "verify", "--verbose", str(signed)])
        output = artifacts / output_name
        shutil.copyfile(signed, output)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-root", help="Android SDK root (or ANDROID_SDK_ROOT)")
    parser.add_argument("--app", choices=("provider", "helper", "both"), default="both")
    parser.add_argument("--output-dir", type=Path, help="Writable directory for the synthetic APKs and test keystores")
    args = parser.parse_args()
    try:
        sdk = sdk_root(args.sdk_root)
        selected = APPS if args.app == "both" else {args.app: APPS[args.app]}
        for app in selected:
            print(build_app(sdk, app, args.output_dir))
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Build error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
