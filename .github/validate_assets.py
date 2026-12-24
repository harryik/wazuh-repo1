"""Check the deployable JSON, saved objects and Sigma metadata before publication."""

import argparse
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
RULE_DIRS = (ROOT / "base/rules/windows", ROOT / "modules/suricata/rules")
INTEGRATIONS = {("windows", "fim"): "wazuh-fim", ("suricata", "eve"): "msp-suricata-eve"}


class WazuhYamlDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, indentless=False)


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


def wazuh_rule(rule):
    # Content Manager assigns its own id. Preserve the Sigma UUID as sigma_id.
    logsource = rule["logsource"].copy()
    key = logsource["product"], logsource.get("service")
    logsource["product"] = INTEGRATIONS.get(key, logsource["product"])
    # Wazuh 5.0 requires an author when updating an existing Draft rule.
    return {
        "metadata": {
            "title": rule["title"],
            "description": rule["description"],
            "author": rule.get("author") or "MSP",
        },
        "sigma_id": rule["id"],
        "status": rule["status"],
        "level": rule["level"],
        "enabled": True,
        "taxonomy": rule["taxonomy"],
        "logsource": logsource,
        "detection": rule["detection"],
        "falsepositives": rule["falsepositives"],
        "tags": rule["tags"],
    }


def validate_rules(schema, fields, write_wazuh):
    seen = set()
    for folder in RULE_DIRS:
        sources = sorted(folder.glob("*.yml"))
        require(sources, folder, "no Sigma rules found")
        target = folder / "wazuh"
        for path in sources:
            raw = path.read_text(encoding="utf-8")
            rule = yaml.safe_load(raw)
            error = next(schema.iter_errors(rule), None)
            require(error is None, path, error.message if error else "")
            identifier = UUID(rule["id"])
            require(identifier.version == 4 and str(identifier) == rule["id"], path, "expected canonical UUIDv4")
            require(identifier not in seen, path, "duplicate Sigma id")
            seen.add(identifier)
            require(rule.get("taxonomy") == "wcs", path, "rules must declare the WCS taxonomy")
            require(rule.get("level") in LEVELS and rule.get("status") in STATUSES, path, "invalid level or status")
            logsource = rule["logsource"]
            require(logsource.get("product") in {"windows", "suricata"}, path, "invalid logsource.product")
            require(logsource.get("category") or logsource.get("service"), path, "specify a category or service")
            require(rule.get("falsepositives"), path, "falsepositives must describe expected benign matches")
            require(any(tag.startswith("attack.") for tag in rule.get("tags", [])), path, "missing ATT&CK tag")
            try:
                parsed_rule = SigmaCollection.from_yaml(raw).rules[0]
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

            output = target / path.name
            rendered = wazuh_rule(rule)
            if write_wazuh:
                target.mkdir(exist_ok=True)
                header = f"# Plik generowany z ../{path.name} przez .github/validate_assets.py --write-wazuh.\n"
                content = yaml.dump(rendered, Dumper=WazuhYamlDumper, allow_unicode=True, sort_keys=False, width=110)
                output.write_text(header + content, encoding="utf-8")
            require(output.is_file(), path, "missing Wazuh export; run --write-wazuh")
            require(yaml.safe_load(output.read_text(encoding="utf-8")) == rendered, output, "stale export; run --write-wazuh")
        require({path.name for path in target.glob("*.yml")} == {path.name for path in sources}, target, "stale export file")


def validate_decoders(fields):
    for path in sorted(ROOT.glob("modules/suricata/decoders/*.yml")):
        decoder = yaml.safe_load(path.read_text(encoding="utf-8"))
        require(decoder.get("name", "").startswith("decoder/"), path, "invalid Wazuh decoder name")
        for stage in decoder.get("normalize", []):
            for mapping in stage.get("map", []):
                for field in mapping:
                    require(field.startswith("_") or field in fields, path, f"unknown decoder target {field}")


def validate_monitor(path, fields):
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
    if kind == "document_level_trigger":
        require(set(monitor_input) == {"doc_level_input"}, path, "expected a document-level input")
        query_names = validate_document_input(path, monitor_input["doc_level_input"], fields)
    else:
        require(set(monitor_input) == {"search"}, path, "expected a search input")
        query = validate_search_input(path, monitor_input["search"], fields)
    for trigger in monitor["triggers"]:
        require(set(trigger) == {kind}, path, "trigger type must match monitor type")
        spec = trigger[kind]
        require(spec["severity"] in {"1", "2", "3", "4", "5"}, path, "invalid Alerting severity")
        require(spec["actions"], path, "missing notification action")
        for action in spec["actions"]:
            require(action["destination_id"] == "{{CHANNEL_ID}}", path, "expected a channel placeholder")
        if kind == "bucket_level_trigger":
            validate_composite(path, query, spec["condition"], fields)
        if kind == "document_level_trigger":
            source = spec["condition"]["script"]["source"]
            match = re.fullmatch(r"query\[name=([a-z0-9_-]+)\]", source)
            require(match and match[1] in query_names, path, "doc-level trigger must reference a named query")


def validate_document_input(path, doc_input, fields):
    indices = doc_input.get("indices", [])
    require(indices and len(indices) == len(set(indices)), path, "expected distinct, explicit findings data streams")
    for index in indices:
        require(re.fullmatch(r"wazuh-findings-v5-[a-z]+(?:-[a-z]+)*", index), path,
                f"doc-level input requires an explicit Wazuh findings data stream: {index}")
    names = set()
    for query in doc_input.get("queries", []):
        name, expression = query["name"], query["query"]
        require(name not in names, path, "duplicate doc-level query name")
        names.add(name)
        require('wazuh.agent.groups:"client-{{CLIENT_ID}}"' in expression, path, "missing doc-level tenant filter")
        require(expression.endswith(" AND NOT _exists_:wazuh.case.status"), path, "missing doc-level case exclusion")
        referenced = re.findall(r"(?<![\w.])([\w.]+):", expression)
        require(set(referenced) - {"_exists_"} <= fields, path, "unknown WCS field in doc-level query")
    require(names, path, "missing document-level query")
    return names


def validate_search_input(path, search, fields):
    require(search["indices"] == ["wazuh-findings-v5-*"], path, "expected a Wazuh 5 findings index")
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-wazuh", action="store_true", help="regenerate the Wazuh import YAML from Sigma")
    args = parser.parse_args()
    for path in sorted(ROOT.rglob("agent.conf")):
        validate_agent_conf(path)
    schema = Draft202012Validator(json.loads(reference_text(SIGMA_SCHEMA)), format_checker=FormatChecker())
    event_fields = indexed_fields("main")
    finding_fields = indexed_fields("findings")
    validate_rules(schema, event_fields, args.write_wazuh)
    validate_decoders(event_fields)
    for path in sorted(ROOT.glob("base/alerting/*.json")):
        validate_monitor(path, finding_fields)
    for path in sorted(ROOT.glob("**/dashboards/*.ndjson")):
        validate_dashboard(path)
    print("Wazuh assets: agent.conf, SigmaHQ schema, WCS fields, monitor wiring and dashboard references passed.")


if __name__ == "__main__":
    main()
