"""Run the monitor templates against a disposable, loopback-only OpenSearch 3.6.0."""

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4


MONITORS = Path(__file__).resolve().parents[1] / "base/alerting"
INDEX = f"wazuh-findings-v5-ci-{uuid4().hex}"
DOC_INDEX = f"{INDEX}-doc"
END = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
KEYWORD = {"type": "keyword"}


def api(port, method, path, body=None, content_type="application/json"):
    payload = None if body is None else (body if isinstance(body, str) else json.dumps(body)).encode()
    request = Request(f"http://127.0.0.1:{port}{path}", data=payload, method=method,
                      headers={"Content-Type": content_type})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"{method} {path}: {error.code} {error.read().decode()}") from error


def sample(agent, tag, age=2, group="client-ci", level="medium", **fields):
    return {
        "@timestamp": (END - timedelta(minutes=age)).isoformat(),
        "wazuh": {"agent": {"id": agent, "groups": [group]}, "rule": {"tags": [tag], "level": level}},
        **fields,
    }


def files(count, agent, **options):
    return [sample(agent, "msp.sensitive-fim", level="informational",
                   file={"path": f"c:/test/{n}.docx"}, **options) for n in range(count)]


def failures(count, agent, ip="192.0.2.10", **options):
    return [sample(agent, "msp.auth-failure", level="informational", source={"ip": ip}, **options)
            for _ in range(count)]


def create_index(port, index):
    api(port, "PUT", f"/{index}", {
        "settings": {"number_of_shards": 3, "number_of_replicas": 0},
        "mappings": {"properties": {
            "@timestamp": {"type": "date_nanos"},
            "wazuh": {"properties": {
                "agent": {"properties": {"id": KEYWORD, "groups": KEYWORD, "last_seen": {"type": "date"}}},
                "rule": {"properties": {"tags": KEYWORD, "level": KEYWORD}},
                "case": {"properties": {"status": KEYWORD}},
            }},
            "event": {"properties": {"dataset": KEYWORD, "code": KEYWORD}},
            "file": {"properties": {"path": KEYWORD}},
            "source": {"properties": {"ip": {"type": "ip"}}},
        }},
    })


def seed(port):
    create_index(port, INDEX)
    events = [
        *files(25, "agent-match"), *failures(8, "agent-match"),
        *files(24, "agent-under"), *failures(7, "agent-under"),
        *files(30, "agent-files-only"), *failures(5, "agent-auth-only"),
        *files(30, "agent-other", group="client-other"),
        *failures(9, "agent-other", ip="192.0.2.20", group="client-other"),
        *files(30, "agent-stale", age=11), *failures(9, "agent-stale", ip="192.0.2.30", age=11),
        *failures(4, "agent-a", ip="192.0.2.40"), *failures(4, "agent-b", ip="192.0.2.40"),
        *failures(7, "agent-a", ip="192.0.2.50"), *failures(1, "agent-other", ip="192.0.2.50", group="client-other"),
        sample("agent-match", "msp.test", level="high"),
        sample("agent-other", "msp.test", level="critical", group="client-other"),
        sample("agent-stale", "msp.test", level="critical", age=6),
    ]
    bulk = "".join(f'{{"index":{{}}}}\n{json.dumps(event)}\n' for event in events)
    response = api(port, "POST", f"/{INDEX}/_bulk?refresh=true", bulk, "application/x-ndjson")
    if response["errors"]:
        raise RuntimeError("could not index the WCS test fixtures")


def evaluate(port, template, end, client="ci", index=INDEX):
    raw = (MONITORS / template).read_text(encoding="utf-8")
    monitor = json.loads(raw.replace("{{CLIENT_ID}}", client))
    monitor["inputs"][0]["search"]["indices"] = [index]
    kind = "query_level_trigger" if monitor["monitor_type"] == "query_level_monitor" else "bucket_level_trigger"
    monitor["triggers"][0][kind]["actions"] = []
    period_end = int(end.timestamp() * 1000)
    result = api(port, "POST", f"/_plugins/_alerting/monitors/_execute?dryrun=true&period_end={period_end}ms", monitor)
    triggers = result.get("trigger_results", {})
    trigger = next(iter(triggers.values()), {})
    error = result.get("error") or result.get("input_results", {}).get("error") or trigger.get("error")
    if error or len(triggers) != 1:
        raise RuntimeError(f"{template}: Alerting evaluation failed: {error or result}")
    if kind == "query_level_trigger":
        return trigger["triggered"]
    return sorted(trigger["agg_result_buckets"])


def check_document_monitor(port):
    create_index(port, DOC_INDEX)
    template = "new-critical-finding.json"
    raw = (MONITORS / template).read_text(encoding="utf-8")
    monitor = json.loads(raw.replace("{{CLIENT_ID}}", "ci"))
    monitor["inputs"][0]["doc_level_input"]["indices"] = [DOC_INDEX]
    monitor["triggers"][0]["document_level_trigger"]["actions"] = []
    endpoint = "/_plugins/_alerting/monitors"
    monitor_id = api(port, "POST", endpoint, monitor)["_id"]

    def expect_alerts(total):
        result = api(port, "POST", f"{endpoint}/{monitor_id}/_execute?dryrun=false")
        errors = [result.get("error"), result.get("input_results", {}).get("error")]
        errors.extend(trigger.get("error") for trigger in result.get("trigger_results", {}).values())
        if any(errors):
            raise RuntimeError(f"{template}: Alerting execution returned {errors}")
        actual = api(port, "GET", f"{endpoint}/alerts?monitorId={monitor_id}")["totalAlerts"]
        if actual != total:
            raise RuntimeError(f"{template}: expected {total} alerts, got {actual}")

    critical = sample("agent-match", "msp.test", level="critical")
    api(port, "PUT", f"/{DOC_INDEX}/_doc/finding?refresh=true", critical)
    api(port, "PUT", f"/{DOC_INDEX}/_doc/other-client?refresh=true",
        sample("agent-other", "msp.test", level="critical", group="client-other"))
    api(port, "PUT", f"/{DOC_INDEX}/_doc/high-only?refresh=true", sample("agent-match", "msp.test", level="high"))
    expect_alerts(1)
    expect_alerts(1)
    for status in ("active", "acknowledged"):
        critical["wazuh"]["case"] = {"status": status}
        api(port, "PUT", f"/{DOC_INDEX}/_doc/finding?refresh=true", critical)
        expect_alerts(1)
    api(port, "PUT", f"/{DOC_INDEX}/_doc/already-assigned?refresh=true", critical)
    expect_alerts(1)
    print(f"{template}: passed tenant, severity and case-update checks.")


def check_windows_event_monitors(port):
    index = f"{INDEX}-windows-events"
    create_index(port, index)
    cases = (
        ("defender-protection.json", "defender", ("5001", "5008", "5013"), "1116"),
        ("windows-audit-changes.json", "security", ("1102", "4719"), "4625"),
    )
    endpoint = "/_plugins/_alerting/monitors"
    monitor_ids = {}
    for template, _, _, _ in cases:
        raw = (MONITORS / template).read_text(encoding="utf-8")
        monitor = json.loads(raw.replace("{{CLIENT_ID}}", "ci"))
        monitor["inputs"][0]["doc_level_input"]["indices"] = [index]
        monitor_ids[template] = api(port, "POST", endpoint, monitor)["_id"]

    def add_event(doc_id, dataset, code, group="client-ci"):
        body = sample("agent-windows", "msp.test", group=group, event={"dataset": dataset, "code": code})
        api(port, "PUT", f"/{index}/_doc/{doc_id}?refresh=true", body)

    for template, dataset, selected, benign in cases:
        expected = {f"{dataset}-{code}" for code in selected}
        for code in selected:
            add_event(f"{dataset}-{code}", dataset, code)
        add_event(f"{dataset}-benign", dataset, benign)
        add_event(f"{dataset}-other-client", dataset, selected[0], group="client-other")
        add_event(f"{dataset}-other-dataset", "system", selected[0])
        monitor_id = monitor_ids[template]
        response = api(port, "POST", f"{endpoint}/{monitor_id}/_execute?dryrun=true")
        trigger, = response["trigger_results"].values()
        error = response.get("error") or response["input_results"].get("error") or trigger.get("error")
        matched = {identifier.split("|", 1)[0] for identifier in trigger["triggeredDocs"]}
        if error or matched != expected:
            raise RuntimeError(f"{template}: expected {expected}, got {matched}, error={error}")
        print(f"{template}: passed event ID, dataset and client checks.")


def check_agent_offline(port):
    index = f"{INDEX}-metrics"
    create_index(port, index)
    template = "agent-offline-14d.json"
    cutoff = END - timedelta(days=14)

    def metric(agent, last_seen, snapshot=END, group="client-ci"):
        doc = sample(agent, "msp.test", group=group, **{"@timestamp": snapshot.isoformat()})
        if last_seen is not None:
            doc["wazuh"]["agent"]["last_seen"] = last_seen.isoformat()
        return doc

    for key, doc in {
        "at-threshold": metric("at-threshold", cutoff),
        "under-threshold": metric("under-threshold", cutoff + timedelta(seconds=1)),
        "reappeared-old": metric("reappeared", cutoff - timedelta(days=1), END - timedelta(minutes=5)),
        "reappeared-new": metric("reappeared", END - timedelta(seconds=1)),
        "never-connected": metric("never-connected", None),
        "expired-metric": metric("expired-metric", cutoff, END - timedelta(minutes=61)),
        "other-client": metric("other-client", cutoff, group="client-other"),
    }.items():
        api(port, "PUT", f"/{index}/_doc/{key}?refresh=true", doc)
    actual = evaluate(port, template, END, index=index)
    assert actual == ["at-threshold"], actual
    absent = evaluate(port, template, END + timedelta(hours=2), index=index)
    assert absent == [], absent
    print(f"{template}: passed threshold, reconnection, expired metrics and client checks.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9200)
    port = parser.parse_args().port
    seed(port)
    checks = {
        "high-findings.json": (True, False),
        "fim-auth-correlation.json": (["agent-match"], []),
        "auth-failures-per-source.json": (["192.0.2.10", "192.0.2.40"], []),
    }
    for template, (expected, expired) in checks.items():
        actual = evaluate(port, template, END)
        after_window = evaluate(port, template, END + timedelta(minutes=11))
        absent_client = evaluate(port, template, END, client="ci-absent")
        if (actual, after_window, absent_client) != (expected, expired, expired):
            raise RuntimeError(
                f"{template}: expected current={expected!r}, expired={expired!r}, empty client={expired!r}; "
                f"got {actual!r}, {after_window!r}, {absent_client!r}"
            )
        print(f"{template}: passed tenant, threshold and time-window checks.")
    check_document_monitor(port)
    check_windows_event_monitors(port)
    check_agent_offline(port)


if __name__ == "__main__":
    main()
