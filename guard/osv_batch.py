"""OSV's querybatch, asked again once when it fails: a request that failed is sent again in pieces of RETRY_CHUNK
queries (a smaller request is less likely to time out). When a piece still fails the error is raised, so the caller
can tell "nothing malicious" from "could not ask" (checks/npm, checks/pypi: a REVIEW for the command)."""
import json
import urllib.request

import net

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
BATCH_MAX = 1000          # OSV's limit per request
RETRY_CHUNK = 200


def _post(queries: list[dict], timeout: float) -> list:
    req = urllib.request.Request(OSV_BATCH_URL, data=json.dumps({"queries": queries}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with net.urlopen(req, timeout=timeout) as resp:
        results = json.loads(resp.read(8 * 1024 * 1024)).get("results") or []
    if len(results) != len(queries):
        raise ValueError(f"OSV answered {len(results)} of {len(queries)} queries")
    return results


def query(queries: list[dict], timeout: float = 15) -> list:
    """One result per query, in order (each {"vulns": [...]} or {}). Raises when a part could not be asked."""
    out: list = []
    for i in range(0, len(queries), BATCH_MAX):
        chunk = queries[i:i + BATCH_MAX]
        try:
            out += _post(chunk, timeout)
        except Exception:
            for j in range(0, len(chunk), RETRY_CHUNK):
                out += _post(chunk[j:j + RETRY_CHUNK], timeout)
    return out
