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
END = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
KEYWORD = {"type": "keyword"}


def api(port, method, path, body, content_type="application/json"):
    payload = (body if isinstance(body, str) else json.dumps(body)).encode()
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
    return [sample(agent, "msp.sensitive-fim", file={"path": f"c:/test/{n}.docx"}, **options) for n in range(count)]


def failures(count, agent, **options):
    return [sample(agent, "msp.auth-failure", source={"ip": "192.0.2.10"}, **options) for _ in range(count)]


def seed(port):
    api(port, "PUT", f"/{INDEX}", {
        "settings": {"number_of_shards": 3, "number_of_replicas": 0},
        "mappings": {"properties": {
            "@timestamp": {"type": "date_nanos"},
            "wazuh": {"properties": {
                "agent": {"properties": {"id": KEYWORD, "groups": KEYWORD}},
                "rule": {"properties": {"tags": KEYWORD, "level": KEYWORD}},
            }},
            "file": {"properties": {"path": KEYWORD}},
            "source": {"properties": {"ip": {"type": "ip"}}},
        }},
    })
    events = [
        *files(25, "agent-match"), *failures(8, "agent-match"),
        *files(24, "agent-under"), *failures(7, "agent-under"),
        *files(30, "agent-files-only"), *failures(5, "agent-auth-only"),
        *files(30, "agent-other", group="client-other"), *failures(9, "agent-other", group="client-other"),
        *files(30, "agent-stale", age=11), *failures(9, "agent-stale", age=11),
        sample("agent-match", "msp.test", level="high"),
        sample("agent-other", "msp.test", level="critical", group="client-other"),
        sample("agent-stale", "msp.test", level="critical", age=6),
    ]
    bulk = "".join(f'{{"index":{{}}}}\n{json.dumps(event)}\n' for event in events)
    response = api(port, "POST", f"/{INDEX}/_bulk?refresh=true", bulk, "application/x-ndjson")
    if response["errors"]:
        raise RuntimeError("could not index the WCS test fixtures")


def evaluate(port, template, end, client="ci"):
    raw = (MONITORS / template).read_text(encoding="utf-8")
    monitor = json.loads(raw.replace("{{CLIENT_ID}}", client))
    monitor["inputs"][0]["search"]["indices"] = [INDEX]
    kind = "query_level_trigger" if template == "high-critical.json" else "bucket_level_trigger"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9200)
    port = parser.parse_args().port
    seed(port)
    checks = {
        "high-critical.json": (True, False),
        "fim-auth-correlation.json": (["agent-match"], []),
        "repeated-auth-failures.json": (["agent-match#192.0.2.10"], []),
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


if __name__ == "__main__":
    main()
