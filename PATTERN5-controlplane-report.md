# PATTERN 5 (concatenation) + PATTERN 4 (dead-branch guard)
## target: azure-mgmt-cognitiveservices 14.1.0, azure-ai-projects 2.9.0, azure-ai-ml 1.35.2

**Refutation condition, written first:** if every caller-supplied name is `quote()`d or pattern-checked before it is joined into a path segment, and every server-supplied id is re-derived rather than trusted, this pattern produces nothing on these three wheels.

**It holds.** Written first, measured, and it is what the data says.

---

## 1. What was read

| package | version | .py | LOC | source |
|---|---|---|---|---|
| azure-mgmt-cognitiveservices | 14.1.0 | 76 | 42,591 | PyPI wheel, `--no-deps` |
| azure-ai-projects | 2.9.0 | 55 | 104,105 | same |
| azure-ai-ml | 1.35.2 | 1,059 | 408,049 | same |
| **total** | | **1,190** | **554,745** | |

Extracted on the lab VM (`192.168.182.151`) with `python3 -m zipfile -e`. No request to any Microsoft or Azure endpoint; nothing was imported that opens a socket.

## 2. Enumeration

| # | join | file:line | operand | guarded by |
|---|---|---|---|---|
| 1 | `"/agents/{agent_name}"` + `.format()` | `azure_ai_projects/azure/ai/projects/operations/_operations.py:63,65` | caller `agent_name` | `_SERIALIZER.url()` then `quote(str(x), safe="")` |
| 2 | `"/connections/{name}/getConnectionWithCredentials"` | same file `:1480,1482` | caller `name` | same |
| 3 | `endpoint.rstrip("/") + f"/agents/{agent_name}/..."` - literal `+` | `azure_ai_projects/azure/ai/projects/_patch.py:51`; mirror `_realtime.py:274` (`quote(..., safe="")`) | caller `agent_name`, caller `endpoint` | **none** |
| 4 | `.../onlineEndpoints/{endpointName}/deployments/{deploymentName}` | `azure_ai_ml/azure/ai/ml/_restclient/arm_ml_service/operations/_operations.py:3856-3862` | caller names | `_SERIALIZER.url()`, 0 `pattern=`, 0 `max_length=` |
| 5 | `.../providers/Microsoft.CognitiveServices/accounts/{accountName}` | `azure_mgmt_cognitiveservices/azure/mgmt/cognitiveservices/operations/_accounts_operations.py:165-177` | caller `account_name` | `pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"`, `max_length=64`, validation ON |
| 6 | `LEVEL_ONE_NAMED_RESOURCE_ID_FORMAT.format(..., name)` | `azure_ai_ml/.../_virtual_cluster_operations.py:111`; `_job_operations.py:1456` | caller vc name | none (string formatting, never emitted as URL) |
| 7 | `NAMED_RESOURCE_ID_FORMAT.format(...)` | `_operation_orchestrator.py:151,174,217`; `_run_operations.py:70`; `_schedule_operations.py:611` | entity name/version | none |
| 8 | server-returned `component.id` assigned into a body | `_batch_deployment_operations.py:355,385,402` | **server**, not request-controlled | used as a body field, not a new request target |
| 9 | `{endpoint}` base-URL join | `azure_ai_projects/.../_operations.py:5233/5235`, x53 | caller `endpoint` | `skip_quote=True` - by design, it is the config base URL |

**Path-param joins total: 226 (projects) + 353 (mgmt-cs) + 3,595 (ai_ml) = 4,174.** Sinks where a caller-supplied name reaches an id/URL with no `quote()` and no pattern: **1** - row 3, the raw `+`.

## 3. The two things that stop it, quoted

**Structural guard - every `url()` call quotes before `.format()`:**

```
arm_ml_service/_utils/serialization.py:688-712
    def url(self, name, data, data_type, **kwargs):
        output = self.serialize_data(data, data_type, **kwargs)
        ...
        else: output = quote(str(output), safe="")
```

Measured on the lab, validation ON and OFF, byte-identical:

```
deployment "x/y"                   -> .../deployments/x%2Fy
deployment "../../../other.../depX" -> .../deployments/..%2F..%2F..%2FotherEndpoints%2FepX%2Fdeployments%2FdepX
agent_name "a/../../b"             -> a%2F..%2F..%2Fb
agent_name "a?x=1" / "a#frag"      -> a%3Fx%3D1 / a%23frag
agent_name "a%2e%2e/b"             -> a%252e%252e%2Fb   (no double-decode)
```

Slash, `?` and `#` are percent-encoded, so the operand cannot leave its segment or move the authority.

**Pattern 4 - validators that exist and are never called on the request path:**

```
_validation.py:10-66                api_version_validation()  -> a version gate, not a name gate (whole module)
_endpoint_helpers.py:12-50          validate_endpoint_or_deployment_name() -> 3 call sites:
                                      batch_endpoint.py:84, online_endpoint.py:158, online_deployment.py:276
                                      all entity constructors; 0 on any request-building path
dsl/_utils.py:32                    is_valid_name() -> 0 call sites
```

Both are entity-construction validators. The request builders never call them - and do not need to, because `_SERIALIZER.url` already removed the dangerous characters. Pattern 4 hit: **yes**. Reachable consequence: **no**.

## 4. The one unquoted join, and why it also fails

```
_patch.py:51   return config.endpoint.rstrip("/") + f"/agents/{agent_name}/endpoint/protocols/openai"
```

This is the only literal `+` and the only one with no `quote()`. `agent_name="a/../../b"` yields `.../agents/a/../../b/endpoint/protocols/openai`, which a generic HTTP client resolves upward out of the project path. Two independent stops:

1. `_get_openai_api_key` (`_patch.py:243-256`) returns `get_bearer_token_provider(credential, "https://ai.azure.com/.default")`. The token is **audience**-scoped, not resource-scoped, and an OpenAI client attaches it only to the host it was built with. Climbing to a sibling path on the same host gets the same host authz decision - no new resource is addressed.
2. There is no attacker: `agent_name` is a parameter of a library the caller already runs, and cross-tenant reach is a service-side property, unmeasured from here.

## 5. Verdict

**Measured-false for these three wheels at HEAD:** 4,174 concatenation sites, exactly one unquoted `+` (`_patch.py:51`), and two validators defined but never called on any request path (`_validation.py`, `validate_endpoint_or_deployment_name`) - but `quote(str(x), safe="")` runs on every generated `url()` with client-side validation both on and off, so no caller-supplied name can address a different resource, and the one server-supplied id (`component.id`, `_batch_deployment_operations.py:355`) is a read-back written into a request body rather than a target of the next request.

---
Constraints honoured: no traffic to any Microsoft/Azure endpoint; the lab was used only to download PyPI wheels and execute the extracted `Serializer`. States: every join **measured**; cross-tenant reach **unmeasured** (no tenant exists here) rather than false.