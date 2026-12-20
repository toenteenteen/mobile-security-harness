"""Command-line entry point. Commands report observed capabilities, not inferred ones."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from uuid import uuid4

from .config import ScopeConfig


def _emit(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m harness", description="Scoped Android client security harness")
    commands = parser.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="Report local tool and device capabilities")
    doctor.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    demo = commands.add_parser("demo", help="Run a clearly labeled synthetic fixture demonstration")
    demo.add_argument("--offline", action="store_true", required=True)

    build = commands.add_parser("lab-build", help="Build and sign the source-controlled synthetic Android lab APK")
    build.add_argument("--sdk-root")
    build.add_argument("--output-dir", type=Path, help="Writable directory for the APK and test keystore")

    platform_build = commands.add_parser("platform-build", help="Build and sign the synthetic provider and helper APKs")
    platform_build.add_argument("--sdk-root")
    platform_build.add_argument("--output-dir", type=Path, help="Writable directory for the APKs and test keystores")

    onboard = commands.add_parser("onboard", help="Discover devices and local APKs; propose configuration for review")
    onboard.add_argument("--artifacts", type=Path, default=Path("."))
    onboard.add_argument("--output", type=Path)

    scope = commands.add_parser("scope", help="Validate an explicit assessment scope")
    scope_sub = scope.add_subparsers(dest="scope_command", required=True)
    scope_validate = scope_sub.add_parser("validate")
    scope_validate.add_argument("--config", required=True, type=Path)

    artifact = commands.add_parser("artifact", help="Inspect or compare APK identity")
    artifact_sub = artifact.add_subparsers(dest="artifact_command", required=True)
    inspect = artifact_sub.add_parser("inspect")
    inspect.add_argument("--path", required=True, type=Path)
    compare = artifact_sub.add_parser("compare")
    compare.add_argument("--full", required=True, type=Path)
    compare.add_argument("--no-protection", required=True, type=Path)
    compare.add_argument("--differences", type=Path, help="JSON manifest of expected differing fields")

    mobsf = commands.add_parser("mobsf", help="Import MobSF scanner candidates without assigning a security verdict")
    mobsf_sub = mobsf.add_subparsers(dest="mobsf_command", required=True)
    mobsf_inspect = mobsf_sub.add_parser("inspect", help="Import a confined local MobSF JSON report")
    mobsf_inspect.add_argument("--report", required=True, type=Path)
    mobsf_inspect.add_argument("--report-root", required=True, type=Path)
    mobsf_inspect.add_argument("--apk", required=True, type=Path)
    mobsf_inspect.add_argument("--apk-root", required=True, type=Path)
    mobsf_inspect.add_argument("--expected-package")
    mobsf_scan = mobsf_sub.add_parser("scan", help="Upload an APK only to an explicit private MobSF origin")
    mobsf_scan.add_argument("--apk", required=True, type=Path)
    mobsf_scan.add_argument("--apk-root", required=True, type=Path)
    mobsf_scan.add_argument("--expected-package")
    mobsf_scan.add_argument("--url", required=True, help="Literal private IP origin with port")
    mobsf_scan.add_argument("--key-env", required=True, help="Name of environment variable holding MobSF API key")
    mobsf_scan.add_argument("--allow-upload", action="store_true", help="Explicitly permit private APK upload for this call")
    mobsf_scan.add_argument("--allow-private-http", action="store_true", help="Allow unencrypted HTTP to a non-loopback private IP")

    tools = commands.add_parser("tools", help="Run scoped external-tool integrations and inspect their availability")
    tools_sub = tools.add_subparsers(dest="tools_command", required=True)
    tools_status = tools_sub.add_parser("status", help="Show local tool availability and integration maturity")
    tools_status.add_argument("--config", type=Path, help="Show the selected assessment scope")
    tools_mobsf = tools_sub.add_parser("mobsf", help="Scan the selected APK with a private MobSF service")
    tools_mobsf.add_argument("--config", required=True, type=Path)
    tools_mobsf.add_argument("--url", required=True, help="Literal private IP origin with port")
    tools_mobsf.add_argument("--key-env", required=True, help="Environment variable containing the MobSF API key")
    tools_mobsf.add_argument("--allow-upload", action="store_true", help="Explicitly permit the selected APK upload")
    tools_mobsf.add_argument("--allow-private-http", action="store_true", help="Allow HTTP to a non-loopback private IP")
    tools_frida = tools_sub.add_parser("frida", help="Observe a registered synthetic lab workflow with Frida")
    tools_frida.add_argument("--config", required=True, type=Path)
    tools_frida.add_argument("--workflow", required=True, choices=("secure_log_control", "insecure_log_case"))
    tools_frida.add_argument("--seconds", type=int, default=20, help="Bounded observation time (5..30 seconds)")
    tools_appium = tools_sub.add_parser("appium", help="Observe a registered synthetic lab UI workflow with Appium")
    tools_appium.add_argument("--config", required=True, type=Path)
    tools_appium.add_argument("--url", default="http://127.0.0.1:4723", help="Local loopback Appium origin")
    tools_msrf = tools_sub.add_parser("msrf", help="Run the selected APK through an external pinned MSRF installation")
    tools_msrf.add_argument("--config", required=True, type=Path)
    tools_msrf.add_argument("--executable", required=True, type=Path, help="Absolute path to the isolated MSRF CLI")
    tools_mobix = tools_sub.add_parser("mobix", help="Analyze a confined traffic flow with pinned Mobix offline")
    tools_mobix.add_argument("--config", required=True, type=Path)
    tools_mobix.add_argument("--flow", required=True, type=Path, help="Private mitmproxy flow file")
    tools_mobix.add_argument("--input-root", required=True, type=Path, help="Allowed private flow directory")
    tools_mobix.add_argument("--mobix-root", required=True, type=Path, help="Pinned external Mobix checkout")
    tools_mobix.add_argument("--python", type=Path, help="Optional absolute path to isolated Python")

    catalog = commands.add_parser("catalog", help="Import pinned official standards snapshot")
    catalog_sub = catalog.add_subparsers(dest="catalog_command", required=True)
    sync = catalog_sub.add_parser("sync")
    sync.add_argument("--config", type=Path, default=Path("configs/catalog.json"))
    sync.add_argument("--verify-online", action="store_true")
    sync.add_argument("--details-file", type=Path, help="Write full entries, relations and unparsed records to JSON")
    applicability = catalog_sub.add_parser("applicability", help="Summarize unresolved lab obligations from a versioned plan")
    applicability.add_argument("--plan", type=Path, default=Path("configs/lab-applicability.example.json"))
    applicability.add_argument("--catalog-config", type=Path, default=Path("configs/catalog.json"))
    applicability.add_argument("--details-file", type=Path, help="Write every obligation and mapping to JSON")

    static = commands.add_parser("static", help="Run narrow signed-APK manifest assertions")
    static_sub = static.add_subparsers(dest="static_command", required=True)
    static_inspect = static_sub.add_parser("inspect")
    static_inspect.add_argument("--config", required=True, type=Path)
    static_inspect.add_argument("--policy", type=Path, help="Approved artifact-bound JSON expectations")
    static_run = static_sub.add_parser("run", help="Store narrow manifest checks as managed artifact-level attempts")
    static_run.add_argument("--config", required=True, type=Path)
    static_run.add_argument("--policy", required=True, type=Path)

    api = commands.add_parser("api", help="Run operator-authored backend response assertions")
    api_sub = api.add_subparsers(dest="api_command", required=True)
    api_run = api_sub.add_parser("run", help="Run one scope and APK-bound API plan")
    api_run.add_argument("--config", required=True, type=Path)
    api_run.add_argument("--plan", required=True, type=Path)

    plan = commands.add_parser("plan", help="Dry-run selected lab assessment plan")
    plan.add_argument("--config", required=True, type=Path)

    replay = commands.add_parser("replay", help="Replay a configured UI workflow on a selected device")
    replay.add_argument("--config", required=True, type=Path)
    replay.add_argument("--workflow", required=True)

    client_observe = commands.add_parser(
        "client-observe", help="Observe a registered workflow and app-PID logs for a verified installed APK")
    client_observe.add_argument("--config", required=True, type=Path)
    client_mode = client_observe.add_mutually_exclusive_group(required=True)
    client_mode.add_argument("--workflow", help="Registered UI workflow")
    client_mode.add_argument("--manual-seconds", type=int,
                             help="5..60 second window for operator actions in the selected app")
    client_observe.add_argument("--expected-artifact-sha256", required=True)
    client_observe.add_argument("--log-pattern", required=True,
                                help="Case-insensitive literal tokens with up to four .* wildcards")
    client_observe.add_argument("--expect", choices=("present", "absent"), default="present")

    run = commands.add_parser("run", help="Execute the synthetic lab security suite and write evidence/reports")
    run.add_argument("--config", required=True, type=Path)
    run.add_argument("--suite", choices=("client_side",), default="client_side")
    run.add_argument("--case", choices=("all", "secure", "insecure", "blocked"), default="all")
    run.add_argument("--install", action="store_true", help="Install the selected APK on the explicit selected device")
    run.add_argument("--allow-physical", action="store_true", help="Allow a selected physical lab device")

    platform_lab = commands.add_parser("platform-lab", help="Run the ordinary-UID synthetic provider lab")
    platform_lab.add_argument("--config", required=True, type=Path)
    platform_lab.add_argument("--case", choices=("all", "secure", "insecure", "blocked"), default="all")
    platform_lab.add_argument("--install", action="store_true", help="Install only the selected provider and helper APKs")
    platform_lab.add_argument("--allow-physical", action="store_true")

    platform_resume = commands.add_parser("platform-resume", help="Resume unfinished provider lab cases from a verified checkpoint")
    platform_resume.add_argument("--config", required=True, type=Path)
    platform_resume.add_argument("--run", required=True)
    platform_resume.add_argument("--allow-physical", action="store_true")

    resume = commands.add_parser("resume", help="Resume pending lab cases from a verified run checkpoint")
    resume.add_argument("--config", required=True, type=Path)
    resume.add_argument("--run", required=True)
    resume.add_argument("--allow-physical", action="store_true")

    report = commands.add_parser("report", help="Rebuild reports from a frozen plan and append-only attempts")
    report.add_argument("--config", required=True, type=Path)
    report.add_argument("--run", required=True)
    report.add_argument("--output", type=Path)

    comparison = commands.add_parser("compare", help="Compare two stored run summaries without assuming equivalent plans")
    comparison.add_argument("--config", required=True, type=Path)
    comparison.add_argument("--baseline", required=True)
    comparison.add_argument("--current", required=True)

    evidence = commands.add_parser("evidence", help="Inspect managed evidence metadata")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_inspect = evidence_sub.add_parser("inspect")
    evidence_inspect.add_argument("--config", required=True, type=Path)
    evidence_inspect.add_argument("--id", required=True)
    evidence_inspect.add_argument("--show-sanitized", action="store_true")
    evidence_retention = evidence_sub.add_parser("retention", help="Plan or explicitly apply managed evidence expiry")
    evidence_retention.add_argument("--config", required=True, type=Path)
    evidence_retention.add_argument("--older-than-days", required=True, type=int)
    evidence_retention.add_argument("--apply", action="store_true", help="Retire expired content; preserve metadata and block later report PASS")

    explore = commands.add_parser("explore", help="Run a bounded planner over registered typed harness tools")
    explore.add_argument("--config", type=Path, help="Bind an authorized scope for live tools")
    provider = explore.add_mutually_exclusive_group(required=True)
    provider.add_argument("--replay-plan", type=Path, help="Operator-authored JSON list of typed proposals")
    provider.add_argument("--model-endpoint", help="Explicit HTTPS JSON planner endpoint")
    explore.add_argument("--model-token-env", help="Environment variable containing the model token")
    explore.add_argument("--allow-external-transfer", action="store_true")
    explore.add_argument("--allow-target-ui-transfer", action="store_true")
    explore.add_argument("--observe-live", action="store_true")
    explore.add_argument("--budget-steps", type=int, default=40)
    explore.add_argument("--budget-seconds", type=int, default=300)
    explore.add_argument("--budget-tokens", type=int, default=100000)
    explore.add_argument("--budget-cost", type=float, default=10.0)

    mcp = commands.add_parser("mcp", help="Serve local scoped tools over MCP stdio")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_serve = mcp_sub.add_parser("serve")
    mcp_serve.add_argument("--config", type=Path, help="Bind one authorized scope at server startup")
    mcp_serve.add_argument("--mobsf-url", help="Explicit private MobSF origin with port")
    mcp_serve.add_argument("--mobsf-key-env", help="Environment variable containing the MobSF API key")
    mcp_serve.add_argument("--allow-mobsf-upload", action="store_true", help="Permit Claude/MCP to upload the selected APK")
    mcp_serve.add_argument("--allow-private-http", action="store_true", help="Allow HTTP to a non-loopback private IP")
    mcp_serve.add_argument("--appium-url", default="http://127.0.0.1:4723", help="Startup-bound loopback Appium origin")
    mcp_serve.add_argument("--api-plan", type=Path, help="Operator-authored API plan bound at server startup")
    mcp_serve.add_argument("--msrf-executable", type=Path, help="Startup-bound isolated MSRF CLI")
    mcp_serve.add_argument("--mobix-root", type=Path, help="Startup-bound pinned Mobix checkout")
    mcp_serve.add_argument("--mobix-flow", type=Path, help="Startup-bound private traffic flow")
    mcp_serve.add_argument("--mobix-input-root", type=Path, help="Allowed private traffic-flow directory")
    mcp_serve.add_argument("--mobix-python", type=Path, help="Optional isolated Python for Mobix")

    dashboard = commands.add_parser("dashboard", help="Serve the local scoped assessment workbench")
    dashboard.add_argument("--config", required=True, type=Path)
    dashboard.add_argument("--port", type=int, default=8765)
    dashboard.add_argument("--allow-actions", action="store_true",
                           help="Enable scope-gated ADB activity and deep-link actions in the local workbench")

    return parser


def _replay(config_path: Path | ScopeConfig, workflow_name: str) -> dict:
    from .artifact import inspect_apk, verify_installed_apk
    from .config import load_config
    from .device import ADBDevice, DeviceLease
    from .ui import load_workflow, replay

    config = config_path if isinstance(config_path, ScopeConfig) else load_config(config_path)
    if config.package_id != "com.example.harnesslab" or config.build_variant != "LAB":
        raise ValueError("This replay command currently supports only the source-controlled synthetic LAB app")
    artifact = inspect_apk(config.artifact_path)
    if artifact.package_id != config.package_id:
        raise ValueError("Observed APK package differs from configured package")
    device = ADBDevice(config.device_serial)
    workflow = load_workflow(config.workflow_path, workflow_name)
    with DeviceLease(config.device_serial, config.evidence_root.parent / ".leases"):
        identity = verify_installed_apk(device.adb, config.device_serial, config.package_id, artifact)
        if not identity["verified"]:
            raise ValueError(f"Installed package identity unresolved: {identity['reason']}")
        device.stop(config.package_id)
        try:
            device.launch(config.package_id, ".MainActivity", str(uuid4()))
            result = replay(device, workflow, allowed_package=config.package_id)
        finally:
            device.stop(config.package_id)
    return {"identity": identity, "workflow": result.to_dict(), "validation_kind": "EMULATOR" if device.snapshot().emulator else "PHYSICAL_DEVICE"}


def _onboard(artifacts: Path, output: Path | None) -> dict:
    from .artifact import ArtifactError, inspect_apk
    from .device import discover_devices

    folder = artifacts.resolve()
    if not folder.is_dir():
        raise ValueError(f"Artifact directory not found: {folder}")
    discovered = []
    for apk in sorted(folder.glob("*.apk"))[:20]:
        try:
            discovered.append(inspect_apk(apk).to_dict())
        except ArtifactError as exc:
            discovered.append({"path": str(apk), "error": str(exc)})
    proposal = {
        "review_required": True,
        "devices": discover_devices(),
        "artifacts": discovered,
        "config_template": {
            "scope_id": "REVIEW_REQUIRED",
            "authorization": "REVIEW_REQUIRED",
            "artifact_path": "REVIEW_REQUIRED",
            "package_id": "REVIEW_REQUIRED",
            "build_variant": "FULL",
            "device_serial": "env:HARNESS_DEVICE_SERIAL",
            "allowed_packages": ["REVIEW_REQUIRED"],
            "allowed_hosts": [],
            "workflow_path": "REVIEW_REQUIRED",
            "evidence_root": "../data/evidence",
        },
    }
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(proposal, indent=2) + "\n", encoding="utf-8")
        proposal["saved_to"] = str(output.resolve())
    return proposal


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "doctor":
            from .doctor import diagnose
            result = diagnose()
            if args.json:
                _emit(result)
            else:
                for name, info in result["tools"].items():
                    print(f"{name}: {info.get('version') or info.get('path') or 'unavailable'}")
                    if not info.get("available") and info.get("remediation"):
                        print(f"  fix: {info['remediation']}")
                print("devices:", ", ".join(f"{d['serial']} ({d['state']})" for d in result["devices"]) or "none")
            return 0
        if args.command in {"lab-build", "platform-build"}:
            import subprocess
            lab_root = Path(__file__).resolve().parent.parent / "lab"
            script = (lab_root / "build.py" if args.command == "lab-build"
                      else lab_root / "platform" / "build.py")
            if not script.is_file():
                raise ValueError("Bundled Android lab build source is missing from this installation")
            default_output = (Path.cwd() / "lab" / "artifacts" if args.command == "lab-build"
                              else Path.cwd() / "lab" / "platform" / "artifacts")
            command = [sys.executable, str(script), "--output-dir", str((args.output_dir or default_output).resolve())]
            if args.sdk_root:
                command += ["--sdk-root", args.sdk_root]
            return subprocess.call(command)
        if args.command == "demo":
            from .runner import offline_demo
            _emit(offline_demo())
            return 0
        if args.command == "onboard":
            _emit(_onboard(args.artifacts, args.output))
            return 0
        if args.command == "scope":
            from .artifact import inspect_apk
            from .config import load_config
            config = load_config(args.config)
            artifact = inspect_apk(config.artifact_path)
            if artifact.package_id != config.package_id:
                raise ValueError("Configured package differs from observed APK package")
            _emit({"valid": True, "scope": config.as_public_dict(), "observed_artifact": artifact.to_dict()})
            return 0
        if args.command == "artifact":
            from .artifact import compare_artifacts, inspect_apk
            if args.artifact_command == "inspect":
                _emit(inspect_apk(args.path).to_dict())
            else:
                declared = json.loads(args.differences.read_text(encoding="utf-8")) if args.differences else None
                _emit(compare_artifacts(inspect_apk(args.full), inspect_apk(args.no_protection), declared))
            return 0
        if args.command == "mobsf":
            from .mobsf_adapter import MobSFClient, MobSFConnection, inspect_report_file
            if args.mobsf_command == "inspect":
                imported = inspect_report_file(
                    args.report, args.apk, allowed_report_root=args.report_root,
                    allowed_artifact_root=args.apk_root,
                    expected_package=args.expected_package,
                )
            else:
                connection = MobSFConnection(
                    base_url=args.url, api_key_env=args.key_env,
                    allow_upload=args.allow_upload,
                    allow_private_http=args.allow_private_http,
                )
                imported = MobSFClient(connection).scan_apk(
                    args.apk, allowed_artifact_root=args.apk_root,
                    expected_package=args.expected_package,
                )
            _emit(imported.to_dict())
            return 0
        if args.command == "tools":
            if args.tools_command == "status":
                from .doctor import diagnose
                from .config import load_config
                diagnosis = diagnose()
                scope = load_config(args.config, require_artifact=False) if args.config else None
                _emit({
                    "schema_version": 1,
                    "validation_kind": "CAPABILITY_DISCOVERY",
                    "security_verdict": None,
                    "scope": scope.as_public_dict() if scope else None,
                    "integrations": {
                        "mobsf": {"mode": "SCOPED_PRIVATE_APK_SCAN", "service_checked": False,
                                  "command": "tools mobsf", "result_kind": "IMPORT"},
                        "msrf": {"mode": "PINNED_EXTERNAL_APK_SCAN", "command": "tools msrf",
                                 "dependency_checked": False, "result_kind": "IMPORT"},
                        "mobix": {"mode": "PINNED_OFFLINE_TRAFFIC_ANALYSIS", "command": "tools mobix",
                                  "dependency_checked": False, "result_kind": "TRAFFIC_CANDIDATE_IMPORT"},
                        "frida": {"mode": "SYNTHETIC_LAB_OBSERVATION",
                                  "cli_detected": diagnosis["tools"]["frida"]["available"],
                                  "live_hook_validated": False, "command": "tools frida",
                                  "result_kind": "INSTRUMENTATION_OBSERVATION"},
                        "appium": {"mode": "SYNTHETIC_LAB_UI_OBSERVATION",
                                   "cli_detected": diagnosis["tools"]["appium"]["available"],
                                   "server_checked": False, "command": "tools appium",
                                   "result_kind": "UI_OBSERVATION"},
                        "api": {"mode": "OPERATOR_AUTHORED_SCOPED_STATUS_ASSERTIONS",
                                "command": "api run", "result_kind": "ASSERTION_RESULT",
                                "security_verdict": None},
                    },
                    "note": "Availability and scanner observations do not establish a security verdict",
                })
                return 0
            if args.tools_command == "mobsf":
                from .config import load_config
                from .mobsf_adapter import MobSFConnection, scan_scoped_apk
                connection = MobSFConnection(
                    base_url=args.url, api_key_env=args.key_env,
                    allow_upload=args.allow_upload,
                    allow_private_http=args.allow_private_http,
                )
                _emit(scan_scoped_apk(load_config(args.config), connection).to_dict())
                return 0
            if args.tools_command == "msrf":
                from .config import load_config
                from .msrf_adapter import run_scoped_msrf_scan
                _emit(run_scoped_msrf_scan(load_config(args.config), args.executable).to_dict())
                return 0
            if args.tools_command == "mobix":
                from .config import load_config
                from .mobix_adapter import analyze_mobix_capture
                _emit(analyze_mobix_capture(
                    load_config(args.config), flow_path=args.flow,
                    input_root=args.input_root, mobix_root=args.mobix_root,
                    python_executable=args.python))
                return 0
            if args.tools_command == "frida":
                from .config import load_config
                from .frida_adapter import observe_synthetic_log
                from .tool_observations import save_frida_observation
                if not 5 <= args.seconds <= 30:
                    raise ValueError("--seconds must be between 5 and 30")
                config = load_config(args.config)
                observation = observe_synthetic_log(config, args.workflow,
                                                    seconds=args.seconds)
                path = save_frida_observation(config, observation)
                sanitized = observation.to_dict()
                sanitized.pop("cleanup_error", None)
                _emit({"observation": sanitized, "observation_path": str(path)})
                return 0 if observation.status == "OBSERVED" else 2
            if args.tools_command == "appium":
                from .config import load_config
                from .appium_lab import observe_synthetic_ui
                observation = observe_synthetic_ui(load_config(args.config), server_url=args.url)
                _emit(observation.to_dict())
                return 0 if observation.status == "OBSERVED" else 2
        if args.command == "catalog":
            if args.catalog_command == "applicability":
                from .applicability import plan_lab_applicability
                full = plan_lab_applicability(args.plan, args.catalog_config)
                result = {key: full[key] for key in ("plan", "counts", "mappings", "limitations")}
                if args.details_file:
                    args.details_file.write_text(json.dumps(full, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                    result["details_file"] = str(args.details_file.resolve())
                else:
                    result["details_available"] = "Pass --details-file PATH to retain every open obligation"
            else:
                from .catalog import sync_catalog
                imported = sync_catalog(args.config, verify_online=args.verify_online)
                result = imported.to_dict()
                if args.details_file:
                    result["details_file"] = str(imported.write_details(args.details_file).resolve())
            _emit(result)
            return 0
        if args.command == "static":
            from .artifact import inspect_apk
            from .config import load_config
            from .static_checks import inspect_manifest_flags
            config = load_config(args.config)
            if args.static_command == "run":
                from .static_assessment import run_static_assessment
                result = run_static_assessment(config, args.policy)
                _emit(result)
                return result["report"]["gate"]["exit_code"]
            policy = None
            if args.policy:
                policy = json.loads(args.policy.read_text(encoding="utf-8"))
                if not isinstance(policy, dict) or policy.get("scope_id") != config.scope_id:
                    raise ValueError("Static policy scope_id does not match selected scope")
                artifact = inspect_apk(config.artifact_path)
                if policy.get("artifact_sha256") != artifact.sha256:
                    raise ValueError("Static policy artifact SHA-256 does not match observed APK")
                if not isinstance(policy.get("expectations"), dict):
                    raise ValueError("Static policy needs an expectations object")
            result = inspect_manifest_flags(config.artifact_path,
                                            expectations=policy["expectations"] if policy else None,
                                            expected_package=config.package_id)
            result["policy_reference"] = str(args.policy.resolve()) if args.policy else None
            _emit(result)
            return 2 if any(check["verdict"] != "PASS" for check in result["checks"]) else 0
        if args.command == "api":
            from .api_checks import run_api_plan
            from .config import load_config
            result = run_api_plan(load_config(args.config), args.plan)
            _emit(result)
            return 0 if result["counts"]["FAIL"] == result["counts"]["INCONCLUSIVE"] == 0 else 2
        if args.command == "plan":
            from .config import load_config
            from .runner import plan_lab
            _emit(plan_lab(load_config(args.config)))
            return 0
        if args.command == "replay":
            result = _replay(args.config, args.workflow)
            _emit(result)
            return 0 if result["workflow"]["completed"] else 2
        if args.command == "client-observe":
            from .client_observe import observe_client
            from .config import load_config
            result = observe_client(
                load_config(args.config), workflow_name=args.workflow,
                expected_artifact_sha256=args.expected_artifact_sha256,
                log_pattern=args.log_pattern, expect=args.expect,
                manual_seconds=args.manual_seconds,
                on_capture_started=(lambda: print(
                    f"App-PID capture active for {args.manual_seconds}s; interact with the selected app now.",
                    file=sys.stderr)) if args.manual_seconds is not None else None,
            )
            _emit(result)
            return 0 if result["execution_state"] == "COMPLETED" and result["assertion_met"] else 2
        if args.command == "run":
            from .config import load_config
            from .runner import run_lab
            cases = ("secure", "insecure", "blocked") if args.case == "all" else (args.case,)
            result = run_lab(load_config(args.config), selected_cases=cases, install=args.install, allow_physical=args.allow_physical)
            _emit(result)
            return result["report"]["gate"]["exit_code"]
        if args.command == "platform-lab":
            from .platform_lab import load_platform_config, run_platform_lab
            cases = ("secure", "insecure", "blocked") if args.case == "all" else (args.case,)
            result = run_platform_lab(load_platform_config(args.config), selected_cases=cases,
                                      install=args.install, allow_physical=args.allow_physical)
            _emit(result)
            return result["report"]["gate"]["exit_code"]
        if args.command == "platform-resume":
            from .platform_lab import load_platform_config, resume_platform_lab
            result = resume_platform_lab(load_platform_config(args.config), args.run,
                                         allow_physical=args.allow_physical)
            _emit(result)
            return result["report"]["gate"]["exit_code"]
        if args.command == "resume":
            from .config import load_config
            from .runner import resume_lab
            result = resume_lab(load_config(args.config), args.run, allow_physical=args.allow_physical)
            _emit(result)
            return result["report"]["gate"]["exit_code"]
        if args.command == "report":
            from .config import load_config
            from .runner import report_run
            result = report_run(load_config(args.config), args.run, output=args.output)
            _emit(result)
            return result["gate"]["exit_code"]
        if args.command == "compare":
            from .config import load_config
            from .runner import compare_runs
            _emit(compare_runs(load_config(args.config), args.baseline, args.current))
            return 0
        if args.command == "evidence":
            from .config import load_config
            from .evidence import EvidenceStore
            store = EvidenceStore(load_config(args.config, require_artifact=False).evidence_root)
            if args.evidence_command == "retention":
                result = (store.apply_retention if args.apply else store.retention_plan)(
                    older_than_days=args.older_than_days
                )
                result["applied"] = args.apply
            else:
                record = store.load(args.id)
                result = asdict(record)
                if args.show_sanitized:
                    if record.restricted:
                        raise ValueError("Raw restricted evidence cannot be printed by this command")
                    result["content"] = store.read_text(record)
            _emit(result)
            return 0
        if args.command == "explore":
            from .agent import AgentBudget, HTTPJSONProvider, ReplayProvider, run_agent
            if args.observe_live and not args.config:
                raise ValueError("--observe-live requires --config")
            if args.replay_plan:
                proposals = json.loads(args.replay_plan.read_text(encoding="utf-8"))
                selected_provider = ReplayProvider(proposals)
            else:
                if not args.model_token_env:
                    raise ValueError("--model-token-env is required with --model-endpoint")
                selected_provider = HTTPJSONProvider(
                    args.model_endpoint, token_env=args.model_token_env,
                    allow_external_transfer=args.allow_external_transfer,
                    allow_target_ui_transfer=args.allow_target_ui_transfer,
                )
            budget = AgentBudget(max_steps=args.budget_steps, max_seconds=args.budget_seconds,
                                 max_tokens=args.budget_tokens, max_cost=args.budget_cost)
            result = run_agent(selected_provider, config_path=args.config, budget=budget, observe_live=args.observe_live)
            _emit(result)
            return 0 if result["status"] == "COMPLETED" else 2
        if args.command == "mcp":
            from .mcp_server import serve_stdio
            if args.api_plan and not args.config:
                raise ValueError("--api-plan requires --config")
            if bool(args.mobsf_url) != bool(args.mobsf_key_env):
                raise ValueError("--mobsf-url and --mobsf-key-env must be supplied together")
            if args.allow_mobsf_upload and (not args.config or not args.mobsf_url):
                raise ValueError("MobSF upload requires --config, --mobsf-url and --mobsf-key-env")
            if args.msrf_executable and not args.config:
                raise ValueError("--msrf-executable requires --config")
            mobix_values = (args.mobix_root, args.mobix_flow, args.mobix_input_root)
            if any(mobix_values) and (not all(mobix_values) or not args.config):
                raise ValueError("Mobix import requires --config, --mobix-root, --mobix-flow and --mobix-input-root")
            if args.mobix_python and not all(mobix_values):
                raise ValueError("--mobix-python requires the Mobix import options")
            connection = None
            if args.mobsf_url:
                from .mobsf_adapter import MobSFConnection
                connection = MobSFConnection(args.mobsf_url, args.mobsf_key_env,
                                             allow_upload=args.allow_mobsf_upload,
                                             allow_private_http=args.allow_private_http)
            serve_stdio(args.config, mobsf_connection=connection, appium_url=args.appium_url,
                        api_plan_path=args.api_plan, msrf_executable=args.msrf_executable,
                        mobix_root=args.mobix_root, mobix_flow=args.mobix_flow,
                        mobix_input_root=args.mobix_input_root, mobix_python=args.mobix_python)
            return 0
        if args.command == "dashboard":
            from .config import load_config
            from .dashboard import serve_dashboard
            serve_dashboard(load_config(args.config, require_artifact=args.allow_actions),
                            port=args.port, allow_actions=args.allow_actions)
            return 0
        raise ValueError("Unsupported command")
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
