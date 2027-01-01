"""Check the deployable JSON, saved objects and Sigma metadata before publication."""

import csv
import json
import re
from pathlib import Path
from urllib.request import urlopen
from uuid import UUID
from xml.etree import ElementTree

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from sigma.collection import SigmaCollection


ROOT = Path(__file__).resolve().parents[1]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
SIGMA_SCHEMA = (
    "https://raw.githubusercontent.com/SigmaHQ/sigma-specification/"
    "ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema/sigma-detection-rule-schema.json"
)
WCS_EVENTS = (
    "https://raw.githubusercontent.com/wazuh/wazuh-indexer-plugins/"
    "80468da7966d4cd2620182b47f64949831408a4b/wcs/stateless/events"
)
RULE_DIRS = {
    ROOT / "base/rules/windows": {"windows", "wazuh-fim"},
    ROOT / "modules/suricata/rules": {"suricata"},
}


def require(condition, path, message):
    if not condition:
        raise SystemExit(f"{path.relative_to(ROOT)}: {message}")


def reference_text(url):
    with urlopen(url, timeout=20) as response:
        return response.read().decode("utf-8-sig")


def indexed_fields(dataset):
    table = reference_text(f"{WCS_EVENTS}/{dataset}/docs/fields.csv")
    return {row["Field"] for row in csv.DictReader(table.splitlines()) if row["Indexed"] == "true"}


def validate_agent_conf(path):
    content = path.read_text(encoding="utf-8-sig")
    content = re.sub(r"^\s*<\?xml\s+[^?]*\?>", "", content, count=1)
    try:
        root = ElementTree.fromstring(f"<config>\n{content}\n</config>")
    except ElementTree.ParseError as error:
        raise SystemExit(f"{path.relative_to(ROOT)}: invalid agent.conf XML: {error}") from error
    for ignore in root.iter("ignore"):
        value = "".join(ignore.itertext()).rstrip()
        require(not value.endswith("\\"), path, f"<ignore> must not end with a backslash: {value!r}")


def validate_windows_sources():
    base = ROOT / "base/agent/windows-base/agent.conf"
    sysmon = ROOT / "base/agent/windows-sysmon/agent.conf"
    base_query = ElementTree.parse(base).findtext("localfile[location='Security']/query")
    sysmon_query = ElementTree.parse(sysmon).findtext("localfile[location='Security']/query")
    # Windows-station groups differ only in which source reports process creation.
    process_event = " or System/EventID=4688"
    require(base_query and base_query.count(process_event) == 1, base, "Security 4688 fallback is missing")
    require(sysmon_query == base_query.replace(process_event, ""), sysmon,
            "Security must match windows-base except for event 4688")


    require(ElementTree.parse(base).find("active-response") is None, base, "local-only option")
    validate_sysmon("workstation", sysmon)
    validate_sysmon("server", ROOT / "base/agent/windows-sysmon-server/agent.conf")


def validate_sysmon(role, sysmon):
    profile = ROOT / f"base/sysmon/sysmonconfig-{role}.xml"
    filtering = ElementTree.parse(profile).find("EventFiltering")
    require(filtering is not None, profile, "missing Sysmon EventFiltering")
    event_ids = {
        "ProcessCreate": {1},
        "NetworkConnect": {3},
        "DriverLoad": {6},
        "CreateRemoteThread": {8},
        "ProcessAccess": {10},
        "FileCreate": {11},
        "RegistryEvent": {12, 13, 14},
        "FileCreateStreamHash": {15},
        "WmiEvent": {19, 20, 21},
        "DnsQuery": {22},
        "ProcessTampering": {25},
    }
    # Sysmon writes service/configuration changes and errors independently of the XML filters.
    expected = {4, 16, 255}
    for event in filtering.findall("RuleGroup/*"):
        require(event.tag in event_ids, profile, f"add {event.tag} to the Wazuh event ID mapping")
        if event.get("onmatch") == "include" and not len(event):
            continue
        expected.update(event_ids[event.tag])
    if role == "server":
        require(ElementTree.parse(sysmon).find("localfile[location='Security']") is None,
                sysmon, "do not override Server/DC Security")
        require(1 not in expected, profile, "server uses 4688")
    else:
        require(1 in expected, profile, "workstation needs process events")

    channel = "Microsoft-Windows-Sysmon/Operational"
    query = ElementTree.parse(sysmon).findtext(f"localfile[location='{channel}']/query") or ""
    ids = [int(value) for value in re.findall(r"\bEventID=(\d+)\b", query)]
    require(len(ids) == len(expected) and set(ids) == expected, sysmon,
            f"Sysmon event IDs must match the profile: expected {sorted(expected)}, got {ids}")

    def included_images(event):
        return {(image.get("condition"), image.text) for image in
                filtering.findall(f".//{event}[@onmatch='include']/Image")}

    network_images = included_images("NetworkConnect")
    require(network_images and network_images == included_images("DnsQuery"), profile,
            "NetworkConnect and DnsQuery must use the same process filters")
    shells = {("end with", "\\" + name) for name in ("cmd.exe", "powershell.exe", "pwsh.exe")}
    require(shells <= network_images, profile, "CMD and PowerShell must be covered by both network filters")


def validate_rules(schema, fields):
    seen = set()
    for folder, products in RULE_DIRS.items():
        paths = sorted(folder.glob("*.yml"))
        require(paths, folder, "no Wazuh rules found")
        require(set(paths) == set(folder.rglob("*.yml")), folder, "keep Wazuh rules directly in this folder")
        for path in paths:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
            require(isinstance(rule, dict), path, "expected a Wazuh rule object")
            require(rule.get("enabled") is True, path, "rule must import enabled")
            metadata = rule.get("metadata")
            require(isinstance(metadata, dict), path, "missing Wazuh metadata")
            for key in ("title", "description", "author"):
                value = metadata.get(key)
                require(isinstance(value, str) and value.strip(), path, f"metadata.{key} must be a non-empty string")
            require(not (set(rule) & {"id", "title", "description", "author"}), path, "use Wazuh metadata and sigma_id")

            # Validate the Sigma representation in memory. The file is ready for Wazuh import.
            sigma = {key: value for key, value in rule.items() if key not in {"metadata", "sigma_id", "enabled"}}
            sigma.update({key: metadata[key] for key in ("title", "description", "author")})
            sigma["id"] = rule.get("sigma_id")
            error = next(schema.iter_errors(sigma), None)
            require(error is None, path, error.message if error else "")
            identifier = UUID(sigma["id"])
            require(identifier.version == 4 and str(identifier) == sigma["id"], path, "expected canonical UUIDv4")
            require(identifier not in seen, path, "duplicate Sigma id")
            seen.add(identifier)
            require(rule.get("taxonomy") == "wcs", path, "rules must declare the WCS taxonomy")
            require(rule.get("level") in LEVELS and rule.get("status") in STATUSES, path, "invalid level or status")
            logsource = rule["logsource"]
            require(logsource.get("product") in products, path, "logsource.product must name a supported integration")
            require(logsource.get("category") or logsource.get("service"), path, "specify a category or service")
            require(rule.get("falsepositives"), path, "falsepositives must describe expected benign matches")
            tags = rule.get("tags", [])
            require(any(tag.startswith("attack.") for tag in tags)
                    or (rule["level"] == "informational" and any(tag.startswith("msp.") for tag in tags)),
                    path, "expected an ATT&CK tag or an informational MSP tag")
            try:
                parsed_rule = SigmaCollection.from_yaml(yaml.safe_dump(sigma)).rules[0]
                # Parsing a condition resolves named selections and fails on unknown ones.
                for condition in parsed_rule.detection.parsed_condition:
                    _ = condition.parsed
            except Exception as error:
                raise SystemExit(f"{path.relative_to(ROOT)}: {error}") from error
            for name, selection in rule["detection"].items():
                if name != "condition":
                    require(isinstance(selection, dict), path, f"{name} must match named WCS fields")
                    for field in selection:
                        require(field.split("|")[0] in fields, path, f"non-indexed or unknown WCS event field: {field}")


def validate_monitor(path, finding_fields, event_fields):
    monitor = json.loads(path.read_text(encoding="utf-8"))
    require(monitor.get("enabled") is False, path, "monitors must import disabled")
    require(monitor.get("type") == "monitor" and monitor.get("triggers"), path, "expected a monitor")
    kind = {
        "query_level_monitor": "query_level_trigger",
        "bucket_level_monitor": "bucket_level_trigger",
        "doc_level_monitor": "document_level_trigger",
    }.get(monitor.get("monitor_type"))
    require(kind, path, "unknown monitor type")
    require(len(monitor.get("inputs", [])) == 1, path, "expected one monitor input")
    monitor_input = monitor["inputs"][0]
    agent_metrics = monitor_input.get("search", {}).get("indices") == ["wazuh-metrics-agents"]
    search_fields = finding_fields
    if agent_metrics:
        require(kind == "bucket_level_trigger", path, "agent metrics require a bucket-level monitor")
        search_fields = {"wazuh.agent.groups", "wazuh.agent.id", "wazuh.agent.last_seen"}
    event_monitor = False
    if kind == "document_level_trigger":
        require(set(monitor_input) == {"doc_level_input"}, path, "expected a document-level input")
        doc_input = monitor_input["doc_level_input"]
        indices = doc_input.get("indices", [])
        event_monitor = bool(indices) and all(index.startswith("wazuh-events-v5-") for index in indices)
        query_names = validate_document_input(
            path, doc_input, event_fields if event_monitor else finding_fields,
            "events" if event_monitor else "findings",
        )
    else:
        require(set(monitor_input) == {"search"}, path, "expected a search input")
        query = validate_search_input(path, monitor_input["search"], search_fields)
    for trigger in monitor["triggers"]:
        require(set(trigger) == {kind}, path, "trigger type must match monitor type")
        spec = trigger[kind]
        require(spec["severity"] in {"1", "2", "3", "4", "5"}, path, "invalid Alerting severity")
        require(isinstance(spec.get("actions"), list), path, "expected an actions list")
        if agent_metrics:
            require(not spec["actions"], path, "agent metrics alert must remain local")
        else:
            require(event_monitor or spec["actions"], path, "missing notification action")
        for action in spec["actions"]:
            require(action["destination_id"] == "{{CHANNEL_ID}}", path, "expected a channel placeholder")
        if kind == "bucket_level_trigger":
            validate_composite(path, query, spec["condition"], search_fields)
        if kind == "document_level_trigger":
            source = spec["condition"]["script"]["source"]
            match = re.fullmatch(r"query\[name=([a-z0-9_-]+)\]", source)
            require(match and match[1] in query_names, path, "doc-level trigger must reference a named query")


def validate_document_input(path, doc_input, fields, stream_family):
    indices = doc_input.get("indices", [])
    require(indices and len(indices) == len(set(indices)), path, "expected distinct, explicit Wazuh 5 data streams")
    for index in indices:
        require(re.fullmatch(rf"wazuh-{stream_family}-v5-[a-z]+(?:-[a-z]+)*", index), path,
                f"doc-level input requires an explicit Wazuh {stream_family} data stream: {index}")
    names = set()
    for query in doc_input.get("queries", []):
        name, expression = query["name"], query["query"]
        require(name not in names, path, "duplicate doc-level query name")
        names.add(name)
        require('wazuh.agent.groups:"client-{{CLIENT_ID}}"' in expression, path, "missing doc-level tenant filter")
        if stream_family == "findings":
            require(expression.endswith(" AND NOT _exists_:wazuh.case.status"), path,
                    "missing doc-level case exclusion")
        referenced = re.findall(r"(?<![\w.])([\w.]+):", expression)
        require(set(referenced) - {"_exists_"} <= fields, path, "unknown WCS field in doc-level query")
    require(names, path, "missing document-level query")
    return names


def validate_search_input(path, search, fields):
    require(search["indices"] in (["wazuh-findings-v5-*"], ["wazuh-metrics-agents"]), path,
            "expected a Wazuh 5 findings or agent metrics stream")
    query = search["query"]
    filters = query["query"]["bool"]["filter"]
    require({"term": {"wazuh.agent.groups": "client-{{CLIENT_ID}}"}} in filters, path, "missing tenant filter")
    ranges = [clause["range"]["@timestamp"] for clause in filters if "range" in clause]
    require(len(ranges) == 1, path, "expected one @timestamp range")
    window = ranges[0]
    require(re.fullmatch(r"\{\{period_end\}\}\|\|-[1-9]\d*m", window["gte"]), path, "invalid window start")
    require(window["lte"] == "{{period_end}}" and window["format"] == "epoch_millis", path, "invalid window end")
    for clause in filters:
        for kind in ("term", "terms"):
            if kind in clause:
                require(set(clause[kind]) <= fields, path, f"unknown WCS filter field: {clause[kind]}")
        if "exists" in clause:
            require(clause["exists"]["field"] in fields, path, "unknown WCS exists field")
    return query


def validate_aggregation_tree(path, aggs):
    for name, body in aggs.items():
        # Inspect only named aggregations. Composite sources use terms internally,
        # and a terms query filter does not affect the alert's bucket-key mapping.
        require(not ({"terms", "multi_terms"} & body.keys()), path, f"non-composite grouping in aggregation {name}")
        if "composite" in body:
            page_size = body["composite"].get("size")
            require(type(page_size) is int and page_size >= 1000, path, f"composite size must be >= 1000: {name}")
        for child in ("aggs", "aggregations"):
            validate_aggregation_tree(path, body.get(child, {}))


def validate_composite(path, query, condition, fields):
    aggs = query.get("aggregations", query.get("aggs", {}))
    parent = condition["parent_bucket_path"]
    require(set(aggs) == {parent} and "composite" in aggs[parent], path, "expected one composite parent bucket")
    validate_aggregation_tree(path, aggs)
    bucket = aggs[parent]
    composite = bucket["composite"]
    require(composite["sources"], path, "missing composite sources")
    sources = [entry for source in composite["sources"] for entry in source.items()]
    require(len(sources) == len({name for name, _ in sources}), path, "duplicate composite key")
    for _, source in sources:
        require(source["terms"]["field"] in fields, path, "unknown WCS grouping field")
    selector = bucket["aggs"]["over"]["bucket_selector"]
    script = condition["script"]
    require(script["lang"] == "painless", path, "expected a Painless trigger")
    require(selector["script"] == script["source"], path, "selector and trigger thresholds differ")
    require(selector["buckets_path"] == condition["buckets_path"], path, "selector and trigger paths differ")
    require(set(re.findall(r"\bparams\.(\w+)", script["source"])) == set(selector["buckets_path"]), path,
            "script parameters do not match buckets_path")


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


def main():
    for path in sorted(ROOT.rglob("agent.conf")):
        validate_agent_conf(path)
    validate_windows_sources()
    schema = Draft202012Validator(json.loads(reference_text(SIGMA_SCHEMA)), format_checker=FormatChecker())
    event_fields = indexed_fields("main")
    finding_fields = indexed_fields("findings")
    validate_rules(schema, event_fields)
    for path in sorted(ROOT.glob("base/alerting/*.json")):
        validate_monitor(path, finding_fields, event_fields)
    for path in sorted(ROOT.glob("**/dashboards/*.ndjson")):
        validate_dashboard(path)
    print("Wazuh assets: agent.conf, SigmaHQ schema, WCS fields, monitor wiring and dashboard references passed.")


if __name__ == "__main__":
    main()
