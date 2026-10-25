"""GraphQL surface discovery and introspection triage.

An exposed introspection endpoint is the highest-value automated finding in
modern web apps: it hands over the entire schema, which turns blind fuzzing into
targeted querying. Not every exposed schema is a reportable issue, so the
result is recorded as a signal and judged by the model rather than asserted.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Paths where GraphQL is commonly mounted.
CANDIDATE_PATHS = (
    "/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/query",
    "/api/query", "/gql", "/api/gql", "/graphiql", "/api/v1/graphql",
    "/api/v2/graphql", "/graphql/v1", "/index.php?graphql",
)

INTROSPECTION_QUERY = {
    "query": "query IntrospectionQuery { __schema { queryType { name } "
             "mutationType { name } types { name kind } } }"
}

# A minimal query used to prove the endpoint executes rather than just existing.
PING_QUERY = {"query": "{ __typename }"}

SENSITIVE_TYPE_HINTS = (
    "user", "account", "admin", "token", "session", "credential", "password",
    "payment", "card", "invoice", "order", "customer", "employee", "internal",
    "secret", "key", "apikey", "permission", "role",
)

SENSITIVE_MUTATION_HINTS = (
    "delete", "update", "create", "reset", "grant", "revoke", "impersonate",
    "transfer", "withdraw", "refund", "promote", "disable", "enable",
)


@dataclass
class GraphQLResult:
    host: str
    url: str = ""
    reachable: bool = False
    introspectable: bool = False
    status: int = 0
    type_count: int = 0
    mutation_count: int = 0
    sensitive_types: list = field(default_factory=list)
    sensitive_mutations: list = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "host": self.host, "url": self.url, "reachable": self.reachable,
            "introspectable": self.introspectable, "status": self.status,
            "type_count": self.type_count, "mutation_count": self.mutation_count,
            "sensitive_types": self.sensitive_types[:40],
            "sensitive_mutations": self.sensitive_mutations[:40],
            "error": self.error,
        }

    def confidence(self) -> float:
        """How much this looks like a reportable exposure."""
        if not self.introspectable:
            return 0.0
        score = 0.45
        if self.sensitive_types:
            score += min(0.25, 0.03 * len(self.sensitive_types))
        if self.sensitive_mutations:
            score += min(0.2, 0.03 * len(self.sensitive_mutations))
        return min(score, 0.9)


def _post(url: str, payload: dict, *, timeout: float = 20.0) -> tuple[int, str]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("User-Agent", UA)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(400_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return exc.code, ""
    except Exception as exc:  # noqa: BLE001
        return -1, str(exc)[:120]


def probe_host(host: str, *, delay: float = 0.4) -> GraphQLResult:
    """Try each candidate path; report the first that answers GraphQL."""
    res = GraphQLResult(host=host)
    for path in CANDIDATE_PATHS:
        url = "https://" + host + path
        status, body = _post(url, PING_QUERY)
        if status == -1:
            continue
        # A real GraphQL answer is JSON carrying a data key for the ping, or an
        # errors array whose entries have GraphQL-shaped members. Plain JSON
        # errors ("service_unavailable"), HTML pages and 404 shells must not
        # count, which is what a substring test on "errors" used to do.
        looks_graphql = False
        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            data = doc.get("data")
            if isinstance(data, dict) and "__typename" in data:
                looks_graphql = True
            else:
                errs = doc.get("errors")
                if isinstance(errs, list) and errs and isinstance(errs[0], dict):
                    if "locations" in errs[0] or "path" in errs[0] or "extensions" in errs[0]:
                        looks_graphql = True
        if status in (200, 400) and looks_graphql:
            res.url = url
            res.reachable = True
            res.status = status
            break
        time.sleep(delay)

    if not res.reachable:
        return res

    status, body = _post(res.url, INTROSPECTION_QUERY)
    if status == -1:
        res.error = "introspection request failed"
        return res

    try:
        doc = json.loads(body)
    except json.JSONDecodeError:
        res.error = "introspection response was not JSON"
        return res

    schema = (doc.get("data") or {}).get("__schema")
    if not schema:
        err = doc.get("errors")
        res.error = ("introspection disabled" if err else "no schema in response")
        return res

    res.introspectable = True
    types = schema.get("types") or []
    res.type_count = len(types)

    for t in types:
        name = (t.get("name") or "")
        low = name.lower()
        if low.startswith("__"):
            continue
        if any(h in low for h in SENSITIVE_TYPE_HINTS):
            res.sensitive_types.append(name)

    mut = (schema.get("mutationType") or {}).get("name")
    if mut:
        status2, body2 = _post(res.url, {
            "query": "query { __type(name: \"%s\") { fields { name } } }" % mut})
        if status2 != -1:
            try:
                d2 = json.loads(body2)
                fields = ((d2.get("data") or {}).get("__type") or {}).get("fields") or []
                res.mutation_count = len(fields)
                for f in fields:
                    low = (f.get("name") or "").lower()
                    if any(h in low for h in SENSITIVE_MUTATION_HINTS):
                        res.sensitive_mutations.append(f.get("name"))
            except json.JSONDecodeError:
                pass

    return res


def scan_hosts(hosts: list[str], *, delay: float = 0.4) -> list[GraphQLResult]:
    out: list[GraphQLResult] = []
    for h in hosts:
        r = probe_host(h, delay=delay)
        if r.reachable:
            out.append(r)
        time.sleep(delay)
    return out
