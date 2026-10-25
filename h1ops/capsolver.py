"""CapSolver API client. Solves reCAPTCHA / hCaptcha / Turnstile and returns tokens."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

BASE = "https://api.capsolver.com"
UA = "h1ops/0.1"


class SolverError(Exception):
    pass


@dataclass
class Solution:
    token: str
    task_id: str
    kind: str
    elapsed: float
    raw: dict

    def as_dict(self) -> dict:
        return {"task_id": self.task_id, "kind": self.kind, "elapsed": round(self.elapsed, 1), "token_len": len(self.token)}


def _post(path: str, body: dict, timeout: float = 30.0) -> dict:
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        raise SolverError(f"HTTP {exc.code} {path}: {raw[:300]}") from exc
    except urllib.error.URLError as exc:
        raise SolverError(f"network failure {path}: {exc.reason}") from exc


class CapSolver:
    """Thin wrapper over createTask / getTaskResult / getBalance."""

    def __init__(self, client_key: str, *, timeout: float = 180.0, interval: float = 3.0) -> None:
        if not client_key:
            raise SolverError("client key is required")
        self.key = client_key
        self.timeout = timeout
        self.interval = interval
        self.spent_usd = 0.0

    def balance(self) -> float:
        body = _post("/getBalance", {"clientKey": self.key})
        if body.get("errorId"):
            raise SolverError(body.get("errorDescription") or "balance failed")
        return float(body.get("balance", 0.0))

    def create_task(self, task: dict) -> str:
        body = _post("/createTask", {"clientKey": self.key, "task": task})
        if body.get("errorId"):
            raise SolverError(f"{body.get('errorCode')}: {body.get('errorDescription')}")
        task_id = str(body.get("taskId", ""))
        if not task_id:
            raise SolverError(f"no taskId in response: {body}")
        return task_id

    def get_result(self, task_id: str) -> dict:
        body = _post("/getTaskResult", {"clientKey": self.key, "taskId": task_id})
        if body.get("errorId"):
            raise SolverError(f"{body.get('errorCode')}: {body.get('errorDescription')}")
        return body

    def solve(self, task: dict, kind: str = "unknown") -> Solution:
        started = time.time()
        task_id = self.create_task(task)
        deadline = started + self.timeout
        while time.time() < deadline:
            body = self.get_result(task_id)
            if body.get("status") == "ready":
                solution = body.get("solution") or {}
                token = solution.get("gRecaptchaResponse") or solution.get("token") or solution.get("captchaAnswer")
                if not token:
                    raise SolverError(f"ready but no token: {solution}")
                return Solution(token=str(token), task_id=task_id, kind=kind, elapsed=time.time() - started, raw=solution)
            time.sleep(self.interval)
        raise SolverError(f"timeout after {self.timeout:.0f}s for {task_id}")

    # ------------------------------------------------------------- task builders

    def recaptcha_v2(self, website_url: str, website_key: str, *, invisible: bool = False) -> Solution:
        return self.solve(
            {
                "type": "ReCaptchaV2TaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
                "isInvisible": invisible,
            },
            kind="recaptcha_v2",
        )

    def recaptcha_v2_enterprise(self, website_url: str, website_key: str, *, page_action: str = "login") -> Solution:
        return self.solve(
            {
                "type": "ReCaptchaV2EnterpriseTaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
                "pageAction": page_action,
            },
            kind="recaptcha_v2_enterprise",
        )

    def recaptcha_v3(self, website_url: str, website_key: str, *, page_action: str, min_score: float = 0.7) -> Solution:
        return self.solve(
            {
                "type": "ReCaptchaV3TaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
                "pageAction": page_action,
                "minScore": min_score,
            },
            kind="recaptcha_v3",
        )

    def turnstile(self, website_url: str, website_key: str, *, action: str = "login") -> Solution:
        return self.solve(
            {
                "type": "AntiTurnstileTaskProxyLess",
                "websiteURL": website_url,
                "websiteKey": website_key,
                "metadata": {"action": action},
            },
            kind="turnstile",
        )

    def hcaptcha(self, website_url: str, website_key: str) -> Solution:
        return self.solve(
            {"type": "HCaptchaTaskProxyLess", "websiteURL": website_url, "websiteKey": website_key},
            kind="hcaptcha",
        )
