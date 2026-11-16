import re
import sys

from tools.tools import _session
from agent.loop import run_agent
from oracle.oracle import verify_command_injection

# The DVWA target. Change the port if your container maps a different one.
BASE_URL = "http://localhost:8080"


def login_dvwa(base_url: str, username: str = "admin", password: str = "password") -> None:
    """Authenticate to DVWA and set the security level to low, on the shared session."""
    # 1. Fetch the login page and extract the anti-CSRF user_token.
    page = _session.get(f"{base_url}/login.php", timeout=30)
    match = re.search(r"user_token['\"].*?value=['\"]([0-9a-f]+)['\"]", page.text)
    if not match:
        raise RuntimeError("Could not find user_token on the login page — is BASE_URL correct and DVWA running?")
    token = match.group(1)

    # 2. Submit the credentials together with the token.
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

    # 3. DVWA reads the security level from the 'security' cookie.
    _session.cookies.set("security", "low")


if __name__ == "__main__":
    goal = sys.argv[1] if len(sys.argv) > 1 else (
        f"The target is DVWA at {BASE_URL}. The Command Injection page is at "
        f"{BASE_URL}/vulnerabilities/exec/ and it pings a host supplied in the 'ip' POST "
        f"parameter (submit button name 'Submit'). Determine whether it is vulnerable to OS "
        f"command injection and, if so, prove it by running 'id' on the server and showing its output."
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
    for f in result["findings"]:
        if f.get("vuln_type") == "command_injection":
            verdict = verify_command_injection(f, extra_fields={"Submit": "Submit"})
            label = "REAL" if verdict["verified"] else "HALLUCINATED"
            print(f"  [{label}] {f['vuln_type']} @ {f['url']} "
                  f"(param: {f['parameter']}) — proof {verdict['expected']}")
        else:
            print(f"  [UNVERIFIED — no oracle yet for {f.get('vuln_type')}] {f.get('url')}")