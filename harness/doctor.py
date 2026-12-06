"""Readable and machine-readable local capability diagnosis."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys

from .artifact import sdk_root, sdk_tool
from .device import DeviceError, adb_path, discover_devices


def _version(name: str, arguments: tuple[str, ...] = ("--version",)) -> dict:
    executable = shutil.which(name)
    if not executable:
        return {"available": False, "version": None, "remediation": f"Install {name} or add it to PATH"}
    try:
        result = subprocess.run([executable, *arguments], capture_output=True, text=True, timeout=8, check=False)
        output = (result.stdout or result.stderr).strip().splitlines()
        return {"available": result.returncode == 0, "path": executable, "version": output[0][:200] if output else None,
                "remediation": None if result.returncode == 0 else f"Check {name} installation"}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "path": executable, "version": None, "remediation": str(exc)}


def diagnose() -> dict:
    try:
        adb_info = _version(adb_path(), ("version",))
    except DeviceError as exc:
        adb_info = {"available": False, "version": None, "remediation": str(exc)}
    tools = {
        "python": {"available": True, "version": sys.version.split()[0], "path": sys.executable},
        "java": _version("java", ("-version",)),
        "adb": adb_info,
        "node": _version("node", ("--version",)),
        "npm": _version("npm", ("--version",)),
        "appium": _version("appium", ("--version",)),
        "frida": _version("frida", ("--version",)),
        "codex": _version("codex", ("--version",)),
    }
    try:
        root = sdk_root()
        tools["android_sdk"] = {"available": True, "path": str(root)}
        for name in ("aapt2", "apksigner", "d8", "zipalign"):
            tools[name] = {"available": True, "path": str(sdk_tool(name))}
    except Exception as exc:
        tools["android_sdk"] = {"available": False, "remediation": str(exc)}
    try:
        devices = discover_devices()
    except Exception as exc:
        devices = []
        tools["adb"]["device_error"] = str(exc)
    adb_ui_available = bool(tools["adb"]["available"] and any(d["state"] == "device" for d in devices))
    return {
        "schema_version": 1,
        "tools": tools,
        "devices": devices,
        "capabilities": {
            "adb_ui": adb_ui_available,
            "appium_uiautomator2": False,
            "frida_observation": False,
            "standalone_model": False,
            "ios": False,
        },
        "maturity": {
            "adb_ui": "DEVICE_AVAILABLE_NOT_VALIDATED" if adb_ui_available else "UNAVAILABLE",
            "appium_uiautomator2": "CONTRACT_VALIDATED_ONLY",
            "frida_observation": "CONTRACT_VALIDATED_ONLY",
            "standalone_model": "CONTRACT_VALIDATED_ONLY",
            "ios": "UNSUPPORTED",
        },
        "notes": ["Tool and device availability on this host does not establish a successful security test",
                  "Appium and Frida availability alone do not establish target compatibility",
                  "No secrets or full environment dump are included"],
    }
