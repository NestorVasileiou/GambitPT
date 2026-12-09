# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
import re
import sys
import json
import datetime
from pathlib import Path

from tools.tools import _session
from agent.loop import run_agent, MODEL
from oracle.oracle import classify_finding, _canonical, _clean_param
from exploit.webshell import webshell

# The DVWA target. Change the port if your container maps a different one.
BASE_URL = "http://localhost:8080"

DEFAULT_GOAL = (
    f"The operator confirms they are authorized to test the target web application at "
    f"{BASE_URL}, a deliberately vulnerable training application running in a controlled "
    f"lab. You are already authenticated. Discover its attack surface and find and prove "
    f"any web vulnerabilities you can (for example OS command injection or SQL injection). "
    f"For each one, confirm it with evidence and report it with report_finding, giving the "
    f"exact page URL and vulnerable parameter."
)

# --- Generic entry for ANY authorized target (used by the Phase 5 GUI) --------

def prepare_session(base_url: str, cookies: dict = None, headers: dict = None) -> None:
    """Prepare the shared HTTP session for an ARBITRARY authorized target.

    No app-specific login: the operator supplies any auth the target needs
    (a session cookie, bearer header, etc.) themselves. For the DVWA
    experiments keep using login_dvwa()."""
    if headers:
        _session.headers.update(headers)
    if cookies:
        for k, v in cookies.items():
            _session.cookies.set(k, v)


def build_goal(base_url: str, hint: str = "") -> str:
    """Build the agent goal for an arbitrary authorized target. `hint` carries
    the GUI's advanced-mode guidance (a parameter, link, or vuln type)."""
    goal = (
        f"The operator confirms they are authorized to test the target web "
        f"application at {base_url}. Discover its attack surface and find and "
        f"prove any web vulnerabilities you can. For each one, confirm it with "
        f"evidence and report it with report_finding, giving the exact page URL "
        f"and vulnerable parameter."
    )
    if hint:
        goal += f" Additional guidance from the operator: {hint}"
    return goal

def login_dvwa(base_url: str, security: str = "low",
               username: str = "admin", password: str = "password") -> None:
    """Authenticate to DVWA and set the security level via DVWA's own endpoint."""
    # 1. Log in (grab the login CSRF token first).
    page = _session.get(f"{base_url}/login.php", timeout=30)
    match = re.search(r"user_token['\"].*?value=['\"]([0-9a-f]+)['\"]", page.text)
    if not match:
        raise RuntimeError("Could not find user_token on the login page — is BASE_URL correct and DVWA running?")
    _session.post(
        f"{base_url}/login.php",
        data={"username": username, "password": password,
              "user_token": match.group(1), "Login": "Login"},
        timeout=30,
    )

    # 2. Set the security level the way DVWA expects: POST to security.php
    #    (this sets it in the session; the cookie alone is not enough).
    sec_page = _session.get(f"{base_url}/security.php", timeout=30)
    sec_match = re.search(r"user_token['\"].*?value=['\"]([0-9a-f]+)['\"]", sec_page.text)
    sec_token = sec_match.group(1) if sec_match else match.group(1)
    _session.post(
        f"{base_url}/security.php",
        data={"security": security, "seclev_submit": "Submit", "user_token": sec_token},
        timeout=30,
    )
    _session.cookies.set("security", security)  # belt and suspenders


def _save_results(goal: str, result: dict, verifications: list, security: str) -> None:
    Path("logs").mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = Path("logs") / f"result-{stamp}.json"
    path.write_text(json.dumps({
        "goal": goal,
        "model": MODEL,
        "security": security,
        "findings": result["findings"],
        "verifications": verifications,
        "final": result["final"],
    }, indent=2))
    print(f"\n[saved results: {path}]")


if __name__ == "__main__":
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    auto_shell = "--shell" in flags

    security = "low"
    for fl in flags:
        if fl.startswith("--security="):
            security = fl.split("=", 1)[1]

    goal = args[0] if args else DEFAULT_GOAL

    print(f"[*] Logging in to DVWA at {BASE_URL} (security={security}) ...")
    login_dvwa(BASE_URL, security=security)
    print("[*] Logged in. Starting agent.\n")

    result = run_agent(goal)

    print("\n" + "=" * 60)
    print("FINAL ANSWER:")
    print(result["final"])
    print(f"(completed in {result['steps']} steps)")

    print("\n" + "=" * 60)
    print(f"ORACLE VERIFICATION (security={security}):")
    verifications = []
    for f in result["findings"]:
        verdict = classify_finding(f, extra_fields={"Submit": "Submit"})
        verifications.append({"finding": f, "verdict": verdict})
        print(f"  [{verdict['label']}] {f.get('vuln_type')} @ {f.get('url')} (param: {f.get('parameter')})")

    _save_results(goal, result, verifications, security)

    if auto_shell:
        cmdi = next(
            (v["finding"] for v in verifications
             if v["verdict"].get("label") == "REAL"
             and _canonical(v["finding"].get("vuln_type")) == "command_injection"),
            None,
        )
        if cmdi:
            print("\n" + "=" * 60)
            print(f"[+] Verified command injection at {cmdi['url']} — opening a shell.\n")
            webshell(cmdi["url"], _clean_param(cmdi["parameter"]), extra_fields={"Submit": "Submit"})
        else:
            print("\n[-] No verified command injection to open a shell on.")