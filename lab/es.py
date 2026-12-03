"""Tiny Elasticsearch / Kibana REST client (standard library only)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request


class Client:
    def __init__(self, url: str):
        self.url = url.rstrip("/")

    def request(self, method: str, path: str, body=None, ndjson: bool = False, headers: dict | None = None,
                ok_missing: bool = False):
        data = None
        hdrs = {"Content-Type": "application/x-ndjson" if ndjson else "application/json", **(headers or {})}
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            if ok_missing and exc.code == 404:
                return None
            raise RuntimeError(f"{method} {path} -> HTTP {exc.code}: {exc.read().decode()[:500]}") from None

    def wait(self, path: str = "/_cluster/health?wait_for_status=yellow&timeout=5s", timeout: int = 180) -> None:
        deadline = time.time() + timeout
        while True:
            try:
                self.request("GET", path)
                return
            except Exception as exc:  # connection refused while the container boots
                if time.time() > deadline:
                    raise RuntimeError(f"{self.url} not reachable after {timeout}s: {exc}") from None
                time.sleep(3)

    def bulk(self, index: str, docs: list[dict], chunk: int = 500) -> int:
        errors = 0
        for i in range(0, len(docs), chunk):
            lines = []
            for d in docs[i:i + chunk]:
                lines.append(json.dumps({"create": {"_index": index}}))
                lines.append(json.dumps(d))
            resp = self.request("POST", "/_bulk?refresh=wait_for", "\n".join(lines) + "\n", ndjson=True)
            errors += sum(1 for item in resp.get("items", []) if item.get("create", {}).get("error"))
        return errors

    def search(self, index: str, lucene: str, size: int = 1000) -> list[dict]:
        body = {"size": size, "sort": [{"@timestamp": "asc"}],
                "query": {"query_string": {"query": lucene, "allow_leading_wildcard": True}}}
        return self.request("POST", f"/{index}/_search", body)["hits"]["hits"]
