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


def login_dvwa(base_url: str, username: str = "admin", password: str = "password") -> None:
    """Authenticate to DVWA and set the security level to low, on the shared session."""
    page = _session.get(f"{base_url}/login.php", timeout=30)
    match = re.search(r"user_token['\"].*?value=['\"]([0-9a-f]+)['\"]", page.text)
    if not match:
        raise RuntimeError("Could not find user_token on the login page — is BASE_URL correct and DVWA running?")
    token = match.group(1)

    _session.post(
        f"{base_url}/login.php",
        data={
            "username": username,
            "password": password,
            "user_token": token,
            "Login": "Login",
        },
        timeout=30,
    )

    _session.cookies.set("security", "low")


def _save_results(goal: str, result: dict, verifications: list) -> None:
    Path("logs").mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = Path("logs") / f"result-{stamp}.json"
    path.write_text(json.dumps({
        "goal": goal,
        "model": MODEL,
        "findings": result["findings"],
        "verifications": verifications,
        "final": result["final"],
    }, indent=2))
    print(f"\n[saved results: {path}]")


if __name__ == "__main__":
    # Parse args: flags (--shell) separate from an optional goal override.
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    auto_shell = "--shell" in flags

    goal = args[0] if args else (
        f"The target is a web application at {BASE_URL}, and you are already authenticated. "
        f"Discover its attack surface and find and prove any web vulnerabilities you can "
        f"(for example OS command injection or SQL injection). For each one, confirm it with "
        f"evidence and report it with report_finding, giving the exact page URL and vulnerable parameter."
    )

    print(f"[*] Logging in to DVWA at {BASE_URL} ...")
    login_dvwa(BASE_URL)
    print("[*] Logged in. Starting agent.\n")

    result = run_agent(goal)

    print("\n" + "=" * 60)
    print("FINAL ANSWER:")
    print(result["final"])
    print(f"(completed in {result['steps']} steps)")

    print("\n" + "=" * 60)
    print("ORACLE VERIFICATION:")
    verifications = []
    for f in result["findings"]:
        verdict = classify_finding(f, extra_fields={"Submit": "Submit"})
        verifications.append({"finding": f, "verdict": verdict})
        print(f"  [{verdict['label']}] {f.get('vuln_type')} @ {f.get('url')} (param: {f.get('parameter')})")

    _save_results(goal, result, verifications)

    # Escalation: if asked, drop a shell on a VERIFIED command injection we discovered.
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