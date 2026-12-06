"""Scoped UIAutomator hierarchy observation and reusable workflow replay."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import time
import xml.etree.ElementTree as ET

from .device import ADBDevice, DeviceError


class UIError(RuntimeError):
    pass


_BOUNDS = re.compile(r"^\[(\d+),(\d+)\]\[(\d+),(\d+)\]$")


@dataclass(frozen=True)
class UINode:
    package_id: str
    resource_id: str
    text: str
    content_desc: str
    class_name: str
    bounds: tuple[int, int, int, int]
    clickable: bool

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class UIScreen:
    nodes: tuple[UINode, ...]
    state_id: str
    observation_channel: str = "ADB_UIAUTOMATOR_HIERARCHY"

    def find(self, selector: dict) -> UINode:
        keys = set(selector)
        if len(keys) != 1 or not keys <= {"resource_id", "text", "content_desc"}:
            raise UIError("Selector must have exactly one of resource_id, text, content_desc")
        key, value = next(iter(selector.items()))
        if not isinstance(value, str) or not value:
            raise UIError("Selector value must be a non-empty string")
        matches = [node for node in self.nodes if getattr(node, key) == value]
        if len(matches) != 1:
            raise UIError(f"Selector {selector} matched {len(matches)} nodes; expected exactly one")
        return matches[0]

    def contains_text(self, text: str, *, package_id: str | None = None) -> bool:
        return any((package_id is None or node.package_id == package_id)
                   and (text in node.text or text in node.content_desc) for node in self.nodes)


def parse_hierarchy(xml: str) -> UIScreen:
    if len(xml.encode("utf-8")) > 2_000_000 or "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
        raise UIError("Hierarchy is too large or contains forbidden XML declarations")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise UIError(f"Invalid UI hierarchy XML: {exc}") from exc
    nodes = []
    state_parts = []
    for element in root.iter("node"):
        attr = element.attrib
        match = _BOUNDS.fullmatch(attr.get("bounds", ""))
        if not match:
            continue
        bounds = tuple(int(v) for v in match.groups())
        node = UINode(
            package_id=attr.get("package", ""),
            resource_id=attr.get("resource-id", ""),
            text=attr.get("text", ""),
            content_desc=attr.get("content-desc", ""),
            class_name=attr.get("class", ""),
            bounds=bounds,
            clickable=attr.get("clickable", "false") == "true",
        )
        nodes.append(node)
        normalized_text = re.sub(r"\d+", "#", node.text)[:80]
        state_parts.append((node.package_id, node.resource_id, node.content_desc, node.class_name, normalized_text))
    if not nodes:
        raise UIError("UI hierarchy contains no observable nodes")
    digest = hashlib.sha256(json.dumps(state_parts, ensure_ascii=False).encode()).hexdigest()[:16]
    return UIScreen(tuple(nodes), digest)


def observe(device: ADBDevice) -> UIScreen:
    return parse_hierarchy(device.hierarchy())


def observe_target(device: ADBDevice, package_id: str, *, max_wait: float = 8) -> UIScreen:
    deadline = time.monotonic() + max_wait
    last_state = "foreground state unavailable"
    while time.monotonic() < deadline:
        try:
            foreground = device.foreground_package()
        except DeviceError as exc:
            foreground = None
            last_state = str(exc)
        screen = observe(device)
        if any(node.package_id == "com.android.systemui" and "keyguard" in node.resource_id
               for node in screen.nodes):
            raise UIError("Device keyguard is visible; unlock the selected lab device before replay")
        if any(node.resource_id.startswith(package_id + ":") and node.package_id != package_id
               for node in screen.nodes):
            raise UIError("UI resource ID and observed node package disagree; refusing out-of-scope action")
        if foreground == package_id and any(node.package_id == package_id for node in screen.nodes):
            return screen
        last_state = f"foreground={foreground!r}, target nodes={sum(node.package_id == package_id for node in screen.nodes)}"
        time.sleep(0.25)
    raise UIError(f"Target package {package_id!r} was not confirmed within {max_wait}s ({last_state})")


def tap_node(device: ADBDevice, node: UINode) -> None:
    x1, y1, x2, y2 = node.bounds
    if x2 <= x1 or y2 <= y1 or x2 > 10000 or y2 > 10000:
        raise UIError(f"Invalid node bounds: {node.bounds}")
    device.tap((x1 + x2) // 2, (y1 + y2) // 2)


@dataclass(frozen=True)
class Workflow:
    name: str
    package_id: str
    steps: tuple[dict, ...]
    max_steps: int
    role: str


def load_workflow(path: str | Path, name: str) -> Workflow:
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UIError(f"Cannot read workflow file {source}: {exc}") from exc
    entries = data.get("workflows") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise UIError("Workflow file requires a workflows list")
    matches = [item for item in entries if isinstance(item, dict) and item.get("name") == name]
    if len(matches) != 1:
        raise UIError(f"Expected exactly one workflow named {name!r}")
    entry = matches[0]
    steps = entry.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > 100:
        raise UIError("Workflow steps must be a non-empty list with at most 100 entries")
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("action") not in {"tap", "assert_text", "wait_text"}:
            raise UIError(f"Unsupported workflow action at step {index}")
        if step["action"] == "tap" and not isinstance(step.get("selector"), dict):
            raise UIError(f"Tap step {index} needs a typed selector")
        if step["action"] != "tap" and not isinstance(step.get("text"), str):
            raise UIError(f"Text step {index} needs text")
    max_steps = entry.get("max_steps", 40)
    if not isinstance(max_steps, int) or not 1 <= max_steps <= 100 or len(steps) > max_steps:
        raise UIError("Workflow max_steps must be 1..100 and cover all steps")
    return Workflow(name, str(entry.get("package_id", "")), tuple(steps), max_steps, str(entry.get("role", "anonymous")))


@dataclass(frozen=True)
class WorkflowResult:
    name: str
    completed: bool
    states: tuple[str, ...]
    trace: tuple[dict, ...]
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def replay(device: ADBDevice, workflow: Workflow, *, allowed_package: str) -> WorkflowResult:
    if workflow.package_id != allowed_package:
        raise UIError("Workflow package is outside the selected scope")
    states: list[str] = []
    trace: list[dict] = []
    try:
        for index, step in enumerate(workflow.steps):
            if index >= workflow.max_steps:
                raise UIError("Workflow step budget exhausted")
            screen = observe_target(device, allowed_package)
            states.append(screen.state_id)
            action = step["action"]
            if action == "tap":
                node = screen.find(step["selector"])
                if node.package_id != allowed_package:
                    raise UIError(f"Refusing tap in package {node.package_id!r}; allowed package is {allowed_package!r}")
                x1, y1, x2, y2 = node.bounds
                cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
                covering = [other for other in screen.nodes
                            if other.package_id not in {"", allowed_package} and other.clickable
                            and other.bounds[0] <= cx < other.bounds[2]
                            and other.bounds[1] <= cy < other.bounds[3]]
                if covering:
                    raise UIError("A foreign clickable window covers the selected tap point")
                tap_node(device, node)
                expected = step.get("postcondition")
                if expected:
                    if not isinstance(expected, str):
                        raise UIError("postcondition must be text")
                    _wait_text(device, expected, allowed_package, max_wait=float(step.get("timeout_seconds", 5)))
            elif action == "assert_text":
                if not screen.contains_text(step["text"], package_id=allowed_package):
                    raise UIError(f"Required text not present: {step['text']!r}")
            elif action == "wait_text":
                _wait_text(device, step["text"], allowed_package, max_wait=float(step.get("timeout_seconds", 5)))
            trace.append({"step": index, "action": action, "state_before": screen.state_id, "result": "completed"})
        final = observe_target(device, allowed_package)
        states.append(final.state_id)
        return WorkflowResult(workflow.name, True, tuple(states), tuple(trace))
    except (UIError, DeviceError) as exc:
        trace.append({"step": len(trace), "result": "blocked", "reason": str(exc)})
        return WorkflowResult(workflow.name, False, tuple(states), tuple(trace), str(exc))


def _wait_text(device: ADBDevice, text: str, package_id: str, *, max_wait: float) -> None:
    if not 0 < max_wait <= 30:
        raise UIError("timeout_seconds must be between 0 and 30")
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        if observe_target(device, package_id, max_wait=min(2, max_wait)).contains_text(text, package_id=package_id):
            return
        time.sleep(0.25)
    raise UIError(f"Postcondition text not observed within {max_wait}s: {text!r}")
