"""Check the dedicated local demo without contacting external providers."""
import argparse
import json
from urllib.request import Request, ProxyHandler, build_opener

client = build_opener(ProxyHandler({}))


def check(port: int, replicas: int) -> None:
    origin = f"http://127.0.0.1:{port}"
    with client.open(origin + "/", timeout=10) as page:
        if b'id="root"' not in page.read():
            raise RuntimeError("React entry page missing")
    instances = set()
    for _ in range(12):
        with client.open(origin + "/api/health/ready", timeout=10) as result:
            if json.load(result) != {"status": "ready"}:
                raise RuntimeError("API dependency check failed")
            instances.add(result.headers["X-Dev-Instance"])
    if None in instances or len(instances) != replicas:
        raise RuntimeError(f"Expected {replicas} API replicas, saw {len(instances)}")
    with client.open(origin + "/api/threats", timeout=10) as result:
        rows = json.load(result)
    if sorted(row["score"] for row in rows) != [0, 40, 60, 80]:
        raise RuntimeError("Unexpected synthetic seed data")
    if any(row["intelligence_source"] != "NOT_CHECKED" for row in rows):
        raise RuntimeError("Expected local-only results")
    payload = dict(timestamp="2026-01-01T00:00:00Z", username="demo",
                   source_ip="192.0.2.8", destination_ip="198.51.100.7",
                   event="Synthetic failed login", failed_attempts=10,
                   country="IN", device="workstation")
    request = Request(origin + "/api/analyze-log", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"})
    with client.open(request, timeout=10) as result:
        preview = json.load(result)
    if preview["score"] != 40 or preview["persisted"] is not False:
        raise RuntimeError("Local rule preview failed")
    with client.open(origin + "/api/threats", timeout=10) as result:
        if json.load(result) != rows:
            raise RuntimeError("Preview modified fixture history")
    print(f"PASS: dashboard HTML, {replicas} API replicas, database, cache and rule preview")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--replicas", type=int, default=1)
    options = parser.parse_args()
    check(options.port, options.replicas)
