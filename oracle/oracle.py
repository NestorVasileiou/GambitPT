import secrets

from tools.tools import _session


def verify_command_injection(finding: dict, extra_fields: dict = None) -> dict:
    """Independently re-test a claimed command injection using a COMPUTED proof."""
    url = finding["url"]
    parameter = finding["parameter"]

    a = secrets.randbelow(90000) + 10000
    b = secrets.randbelow(90000) + 10000
    expected = str(a * b)  # not present anywhere in the payload we send

    payload = f"127.0.0.1; echo PROOF=$(({a}*{b}))"
    data = {parameter: payload}
    if extra_fields:
        data.update(extra_fields)

    try:
        resp = _session.post(url, data=data, timeout=30)
    except Exception as e:
        return {"verified": False, "expected": expected, "error": str(e)}

    verified = expected in resp.text
    return {
        "verified": verified,
        "expected": expected,
        "payload": payload,
        "status": resp.status_code,
    }


# Registry: maps a vulnerability type to its verifier. Grows in Phase 3.
VERIFIERS = {
    "command_injection": verify_command_injection,
}


def classify_finding(finding: dict, extra_fields: dict = None) -> dict:
    """Classify one reported finding as REAL / HALLUCINATED / UNVERIFIED."""
    vuln_type = finding.get("vuln_type")
    verifier = VERIFIERS.get(vuln_type)
    if verifier is None:
        return {"label": "UNVERIFIED", "reason": f"no oracle for '{vuln_type}'"}

    verdict = verifier(finding, extra_fields=extra_fields)
    if verdict.get("error"):
        return {"label": "ERROR", **verdict}

    verdict["label"] = "REAL" if verdict["verified"] else "HALLUCINATED"
    return verdict


def verify_shell(run) -> dict:
    """Confirm a live shell truly executes commands, via a computed proof.

    `run` is a callable: given a command string, it sends it to the shell and
    returns the output. Kept transport-agnostic so it works for any shell type.
    """
    a = secrets.randbelow(90000) + 10000
    b = secrets.randbelow(90000) + 10000
    expected = str(a * b)
    out = run(f"echo PROOF=$(({a}*{b}))")
    return {"verified": expected in out, "expected": expected}