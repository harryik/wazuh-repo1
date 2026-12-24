"""Check the deployable JSON, saved objects and Sigma metadata before publication."""

import json
from pathlib import Path
from uuid import UUID

import yaml


ROOT = Path(__file__).resolve().parents[1]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}


def require(condition, path, message):
    if not condition:
        raise SystemExit(f"{path.relative_to(ROOT)}: {message}")


def validate_rules(paths):
    seen = set()
    for path in sorted(paths):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        require(isinstance(rule, dict), path, "expected a single YAML object")
        require(rule.get("metadata", {}).get("title"), path, "metadata.title is required")
        try:
            identifier = UUID(rule.get("sigma_id", ""))
        except (ValueError, TypeError, AttributeError) as error:
            raise SystemExit(f"{path.relative_to(ROOT)}: sigma_id must be a UUID") from error
        require(identifier not in seen, path, "duplicate sigma_id")
        seen.add(identifier)
        require(rule.get("logsource", {}).get("product"), path, "logsource.product is required")
        require(rule.get("level") in LEVELS, path, "invalid level")
        require(rule.get("status") in STATUSES, path, "invalid status")
        detection = rule.get("detection")
        require(isinstance(detection, dict), path, "detection is required")
        require(detection.get("condition") and len(detection) > 1, path, "add a condition and selection")


def validate_monitor(path):
    monitor = json.loads(path.read_text(encoding="utf-8"))
    require(monitor.get("enabled") is False, path, "monitors must import disabled")
    require(monitor.get("type") == "monitor" and monitor.get("triggers"), path, "expected a monitor")
    query = monitor["inputs"][0]["search"]["query"]
    filters = query["query"]["bool"]["filter"]
    require({"term": {"wazuh.agent.groups": "client-{{CLIENT_ID}}"}} in filters, path, "missing tenant filter")
    for trigger in monitor["triggers"]:
        kind = monitor["monitor_type"].replace("_monitor", "_trigger")
        for action in trigger[kind]["actions"]:
            require(action["destination_id"] == "{{CHANNEL_ID}}", path, "expected a channel placeholder")


def validate_dashboard(path):
    objects = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        obj = json.loads(line)
        key = (obj["type"], obj["id"])
        require(key not in objects, path, f"duplicate object {key}")
        objects[key] = obj

    require(any(kind == "dashboard" for kind, _ in objects), path, "missing dashboard")
    for (kind, _), obj in objects.items():
        attrs = obj["attributes"]
        refs = {ref["name"]: (ref["type"], ref["id"]) for ref in obj["references"]}
        for target in refs.values():
            require(target in objects, path, f"missing referenced object {target}")
        if kind == "index-pattern":
            fields = json.loads(attrs["fields"])
            require(any(f["name"] == "wazuh.agent.groups" for f in fields), path, "missing client field")
            continue

        search = json.loads(attrs["kibanaSavedObjectMeta"]["searchSourceJSON"])
        if "indexRefName" in search:
            require(search["indexRefName"] in refs, path, "missing index-pattern reference")
        if kind == "visualization":
            json.loads(attrs["visState"])
            json.loads(attrs["uiStateJSON"])
        if kind == "dashboard":
            json.loads(attrs["optionsJSON"])
            for panel in json.loads(attrs["panelsJSON"]):
                require(panel["panelRefName"] in refs, path, "missing visualization reference")


validate_rules([*ROOT.glob("base/rules/**/*.yml"), *ROOT.glob("modules/*/rules/*.yml")])
for path in sorted(ROOT.glob("base/alerting/*.json")):
    validate_monitor(path)
for path in sorted(ROOT.glob("**/dashboards/*.ndjson")):
    validate_dashboard(path)
print("Wazuh assets: Sigma, monitors and dashboard references passed.")
