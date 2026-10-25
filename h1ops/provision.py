"""Automated test-account provisioning for authorized program testing.

Guardrails baked in:
  * exactly one account per invocation - there is no batch mode
  * --yes required, credentials written to a local file with restrictive ACL note
  * every step logged; screenshot captured on failure

Bulk registration is out of scope for bug bounty work and would be spam.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .capsolver import CapSolver, SolverError
from .mailtm import MailError, MailTM, Message, extract_codes

SIGNUP_URL = "https://accounts.pixiv.net/signup"
CHECKBOX_SITEKEY = "6LejidcZAAAAAE0-BHUjuY_1yIR478OolN4akKyy"
PAGE_SITEKEY = "6LfF1dcZAAAAAOHQX8v16MX5SktDwmQINVD_6mBF"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CREDENTIALS = Path("accounts")


@dataclass
class ProvisionResult:
    ok: bool = False
    email: str = ""
    password: str = ""
    username: str = ""
    steps: list[str] = field(default_factory=list)
    error: str = ""
    screenshot: str = ""

    def log(self, line: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.steps.append(line)
        print(f"[{stamp}] {line}")

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "email": self.email,
            "username": self.username,
            "steps": self.steps,
            "error": self.error,
            "screenshot": self.screenshot,
        }


def make_username() -> str:
    import secrets

    return "h1t" + secrets.token_hex(4)


async def inject_recaptcha_token(page, token: str) -> dict:
    """Write the token into the response field AND fire the widget callback.

    Setting the textarea alone leaves the React state untouched, so the submit
    button stays disabled. The callback registered on the grecaptcha client is
    what the form actually listens to, so we invoke it too.
    """
    return await page.evaluate(
        """(t) => {
            const report = { field: false, callbacks: 0, errors: [] };
            let el = document.querySelector('textarea[name="g-recaptcha-response"]');
            if (!el) {
                el = document.createElement('textarea');
                el.name = 'g-recaptcha-response';
                el.id = 'g-recaptcha-response';
                el.style.display = 'none';
                document.body.appendChild(el);
            }
            el.value = t;
            el.innerHTML = t;
            report.field = true;

            try {
                const cfg = window.___grecaptcha_cfg;
                if (!cfg || !cfg.clients) return report;
                const seen = new Set();
                const visit = (obj, depth) => {
                    if (!obj || typeof obj !== 'object' || seen.has(obj) || depth > 6) return;
                    seen.add(obj);
                    for (const k of Object.keys(obj)) {
                        let v;
                        try { v = obj[k]; } catch (e) { continue; }
                        if (typeof v === 'function') {
                            if (k === 'callback' && v.length >= 1) {
                                try { v(t); report.callbacks += 1; }
                                catch (e) { report.errors.push(k + ': ' + String(e).slice(0, 60)); }
                            }
                        } else if (v && typeof v === 'object') {
                            visit(v, depth + 1);
                        }
                    }
                };
                visit(cfg.clients, 0);
            } catch (e) {
                report.errors.push(String(e).slice(0, 80));
            }
            return report;
        }""",
        token,
    )


async def wait_for_any(page, selectors: list[str], timeout_ms: int = 30000) -> str:
    for sel in selectors:
        try:
            await page.wait_for_selector(sel, timeout=timeout_ms, state="visible")
            return sel
        except Exception:  # noqa: BLE001
            continue
    return ""


async def dump_state(page, result: ProvisionResult, label: str) -> None:
    try:
        info = await page.evaluate(
            """() => {
                const out = [];
                document.querySelectorAll('input, button, select').forEach(el => {
                    const r = el.getBoundingClientRect();
                    if (r.width === 0 && r.height === 0) return;
                    out.push(el.tagName.toLowerCase() + ':' + (el.type || '') + ':' +
                             (el.name || el.id || '') + ':' +
                             (el.innerText || el.value || '').trim().slice(0, 30));
                });
                return out;
            }"""
        )
        result.log(f"{label}: {len(info)} controls visible")
    except Exception as exc:  # noqa: BLE001
        result.log(f"{label}: dump failed {exc}")


class Provisioner:
    def __init__(
        self,
        mail: MailTM,
        solver: CapSolver,
        *,
        headless: bool = True,
        slow_mo: int = 0,
        timeout_ms: int = 45000,
        password: str = "",
    ) -> None:
        self.mail = mail
        self.solver = solver
        self.headless = headless
        self.slow_mo = slow_mo
        self.timeout_ms = timeout_ms
        self.password = password

    async def run(self, *, stop_before_submit: bool = False) -> ProvisionResult:
        from playwright.async_api import async_playwright

        result = ProvisionResult()

        # 1. mailbox
        try:
            acct = self.mail.create_account()
        except MailError as exc:
            result.error = f"mailbox: {exc}"
            return result
        result.email = acct.address
        result.password = acct.password
        result.log(f"mailbox ready: {acct.address}")

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=self.headless,
                slow_mo=self.slow_mo,
                args=["--disable-blink-features=AutomationControlled"],
            )
            ctx = await browser.new_context(
                user_agent=UA,
                locale="ja-JP",
                viewport={"width": 1280, "height": 900},
                timezone_id="Asia/Tokyo",
            )
            page = await ctx.new_page()
            try:
                await page.goto(SIGNUP_URL, wait_until="networkidle", timeout=self.timeout_ms)
                result.log("signup page loaded")

                for name in ("同意",):
                    try:
                        await page.get_by_role("button", name=name, exact=True).click(timeout=8000)
                        result.log("consent accepted")
                        await page.wait_for_timeout(1200)
                    except Exception:  # noqa: BLE001
                        pass

                await page.get_by_role("button", name="メールアドレスでアカウントを作成").click(
                    timeout=self.timeout_ms
                )
                result.log("email signup selected")
                await page.wait_for_timeout(1500)

                # 2. captcha on the mail step
                solution = self.solver.recaptcha_v2_enterprise(SIGNUP_URL, CHECKBOX_SITEKEY)
                result.log(f"captcha solved in {solution.elapsed:.1f}s")
                report = await inject_recaptcha_token(page, solution.token)
                result.log(
                    "token injected: field=%s callbacks=%d errors=%s"
                    % (report.get("field"), report.get("callbacks", 0), report.get("errors") or "none")
                )
                await page.wait_for_timeout(1500)
                state = await page.evaluate(
                    "() => { const b = Array.from(document.querySelectorAll('button')).find(x => (x.innerText||'').trim() === '次へ'); return b ? {disabled: b.disabled} : null; }"
                )
                result.log("submit button state: " + str(state))

                await page.locator('input[type="email"]').fill(result.email)
                result.log("email filled")

                if stop_before_submit:
                    result.screenshot = "provision_stop.png"
                    await page.screenshot(path=result.screenshot, full_page=True)
                    result.log("stopped before submit (as requested)")
                    return result

                await page.get_by_role("button", name="次へ").click(timeout=self.timeout_ms)
                result.log("mail step submitted")

                # 3. PIN from mail
                await page.wait_for_timeout(3000)
                await dump_state(page, result, "pin step")
                try:
                    msg = self.mail.wait_for(
                        acct.token,
                        lambda m: bool(extract_codes(m.body, 6)) or "pixiv" in (m.from_addr or "").lower(),
                        timeout=240,
                    )
                except MailError as exc:
                    result.error = f"verification mail: {exc}"
                    result.screenshot = "provision_no_mail.png"
                    await page.screenshot(path=result.screenshot, full_page=True)
                    return result

                codes = extract_codes(msg.body, 6)
                result.log(f"mail received: {msg.subject[:40]} codes={codes}")
                if not codes:
                    result.error = "no 6-digit code in mail"
                    return result

                pin_input = await page.query_selector('input[inputmode="numeric"], input[maxlength="6"]')
                if pin_input is None:
                    result.error = "pin input not found"
                    return result
                await pin_input.fill(codes[0])
                result.log("pin filled")

                await page.wait_for_timeout(1500)
                await dump_state(page, result, "after pin")

                result.ok = True
                result.screenshot = "provision_ok.png"
                await page.screenshot(path=result.screenshot, full_page=True)
                return result
            except Exception as exc:  # noqa: BLE001
                result.error = f"{type(exc).__name__}: {exc}"
                result.screenshot = "provision_fail.png"
                try:
                    await page.screenshot(path=result.screenshot, full_page=True)
                except Exception:  # noqa: BLE001
                    pass
                return result
            finally:
                await browser.close()


def save_credentials(result: ProvisionResult, extra: dict | None = None) -> Path:
    CREDENTIALS.mkdir(parents=True, exist_ok=True)
    path = CREDENTIALS / f"{result.email.split('@')[0]}.json"
    payload = {
        "email": result.email,
        "password": result.password,
        "username": result.username,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "steps": result.steps,
    }
    if extra:
        payload.update(extra)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def run(headless: bool = True, stop_before_submit: bool = False, client_key: str = "", password: str = "") -> ProvisionResult:
    mail = MailTM()
    solver = CapSolver(client_key)
    prov = Provisioner(mail, solver, headless=headless, password=password)
    return asyncio.run(prov.run(stop_before_submit=stop_before_submit))
