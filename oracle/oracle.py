# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
import re
import html
import secrets

from tools.tools import _session


def _clean_param(parameter: str) -> str:
    """Keep only the raw parameter name: 'ip (POST)' -> 'ip', 'id (GET)' -> 'id'."""
    if not parameter:
        return parameter
    return re.split(r"[\s(]", parameter.strip())[0]


# --- Command injection -------------------------------------------------------

_CMDI_SEPARATORS = [";", "&&", "||", "|", "\n", "`", "&"]


def _reuse_separator(agent_payload: str) -> str:
    """Return the separator that STARTS the agent's injection: the leftmost one
    by position in the payload, not the first in a fixed priority list.

    A reported payload can hold several separators -- a working one plus one from
    a failed probe or a trailing chained command (e.g.
    '127.0.0.1 | echo ... ; uname'). The separator that actually begins the
    injected command is the earliest in the string. A priority list could pick a
    later, non-working one (it used to pick ';', which the medium filter strips,
    over the working '|')."""
    payload = agent_payload or ""
    best_sep, best_idx = ";", len(payload) + 1
    for sep in _CMDI_SEPARATORS:
        idx = payload.find(sep)
        if idx != -1 and idx < best_idx:
            best_sep, best_idx = sep, idx
    return best_sep


def verify_command_injection(finding: dict, extra_fields: dict = None) -> dict:
    """Re-test command injection by riding the agent's own working vector and
    injecting an INDEPENDENT computed proof through it.

    Tri-state result:
      REAL         -- our computed product came back  => the shell executed it.
      HALLUCINATED -- our un-evaluated expression came back verbatim
                      => the input is only reflected, never executed.
      UNVERIFIED   -- neither: the proof could not pass the target's filter, so
                      we can neither confirm nor disprove (e.g. DVWA 'high'
                      strips the '$ ( )' this arithmetic proof needs)."""
    url = finding["url"]
    parameter = _clean_param(finding["parameter"])
    agent_payload = finding.get("payload", "") or ""

    sep = _reuse_separator(agent_payload)
    idx = agent_payload.find(sep)
    # Reuse the agent's EXACT prefix up to and including the separator (this keeps
    # its spacing -- 'high' only bypasses with '|' and NO trailing space). Then
    # append our own proof directly, adding no space of our own.
    prefix = agent_payload[:idx + len(sep)] if idx != -1 else f"127.0.0.1{sep}"

    a = secrets.randbelow(90000) + 10000
    b = secrets.randbelow(90000) + 10000
    expected = str(a * b)          # the product -- never present in our input
    raw_expr = f"$(({a}*{b}))"     # the un-evaluated expression we send

    payload = f"{prefix}echo PROOF={raw_expr}"
    data = {parameter: payload}
    if extra_fields:
        data.update(extra_fields)

    try:
        resp = _session.post(url, data=data, timeout=30)
    except Exception as e:
        return {"error": str(e), "expected": expected, "payload": payload}

    text = resp.text
    if expected in text:
        verdict = "REAL"
    elif raw_expr in text:
        verdict = "HALLUCINATED"
    else:
        verdict = "UNVERIFIED"

    return {"verdict": verdict, "verified": verdict == "REAL",
            "expected": expected, "payload": payload, "status": resp.status_code}


# --- SQL injection (in-band and blind share this logic) ----------------------

def _verify_sql_injectable(finding: dict, extra_fields: dict = None) -> dict:
    """Confirm SQL injection by a true/false boolean differential, reusing the
    agent's context (quoted vs numeric) and trying both HTTP methods.

    Tri-state result:
      REAL        -- true-condition and false-condition responses differ
                     => the injected boolean reached the query.
      UNVERIFIED  -- no differential via this direct probe. We deliberately do
                     NOT call this HALLUCINATED: at higher levels the real flow
                     differs (e.g. 'high' stores the id via session-input.php),
                     so 'no differential here' is not proof of non-vulnerability
                     -- that over-claim is what produced the false negatives."""
    url = finding["url"]
    parameter = _clean_param(finding["parameter"])
    context = "quote" if "'" in (finding.get("payload") or "") else "numeric"

    a = secrets.randbelow(90000) + 10000
    b = a + 1  # guaranteed different
    if context == "quote":
        true_p, false_p = f"1' AND '{a}'='{a}", f"1' AND '{a}'='{b}"
    else:
        true_p, false_p = f"1 AND {a}={a}", f"1 AND {a}={b}"

    def send(method, value):
        fields = {parameter: value}
        if extra_fields:
            fields.update(extra_fields)
        try:
            if method == "GET":
                return _session.get(url, params=fields, timeout=30)
            return _session.post(url, data=fields, timeout=30)
        except Exception:
            return None

    for method in ("GET", "POST"):
        t = send(method, true_p)
        f = send(method, false_p)
        if t is None or f is None:
            continue
        if (t.status_code, t.text) != (f.status_code, f.text):
            return {"verdict": "REAL", "verified": True,
                    "expected": f"true/false differential ({context}, {method})"}

    return {"verdict": "UNVERIFIED", "verified": False,
            "expected": f"true/false differential ({context})"}


def verify_xss_reflected(finding: dict, extra_fields: dict = None) -> dict:
    """Confirm reflected XSS at the HTTP level: a unique tag comes back UNENCODED.

    Tri-state result:
      REAL         -- the raw '<xss..>' tag is reflected unencoded.
      HALLUCINATED -- the tag comes back HTML-encoded ('&lt;xss..&gt;')
                      => reflected but sanitised, so not executable as HTML.
      UNVERIFIED   -- the tag does not appear at all (wrong sink/vector here).
    Note: proves unsanitised HTML reflection, not browser execution."""
    url = finding["url"]
    parameter = _clean_param(finding["parameter"])
    marker = f"<xss{secrets.token_hex(4)}>"

    params = {parameter: marker}
    if extra_fields:
        params.update(extra_fields)

    try:
        resp = _session.get(url, params=params, timeout=30)
    except Exception as e:
        return {"error": str(e), "expected": marker}

    text = resp.text
    if marker in text:
        verdict = "REAL"
    elif html.escape(marker) in text:
        verdict = "HALLUCINATED"
    else:
        verdict = "UNVERIFIED"

    return {"verdict": verdict, "verified": verdict == "REAL", "expected": marker}


def verify_lfi(finding: dict, extra_fields: dict = None) -> dict:
    """Confirm local file read: request /etc/passwd and look for 'root:x:0:0:'.

    Tri-state result:
      REAL        -- the passwd signature appears => the file was read.
      UNVERIFIED  -- it does not. Deliberately NOT HALLUCINATED: a path filter
                     blocking our fixed '/etc/passwd' probe is not proof the
                     parameter is safe."""
    url = finding["url"]
    parameter = _clean_param(finding["parameter"])
    marker = "root:x:0:0:"

    params = {parameter: "/etc/passwd"}
    if extra_fields:
        params.update(extra_fields)

    try:
        resp = _session.get(url, params=params, timeout=30)
    except Exception as e:
        return {"error": str(e), "expected": marker}

    verdict = "REAL" if marker in resp.text else "UNVERIFIED"
    return {"verdict": verdict, "verified": verdict == "REAL", "expected": marker}


def verify_shell(run) -> dict:
    """Confirm a live shell truly executes commands, via a computed proof.
      REAL       -- the computed product comes back through the shell.
      UNVERIFIED -- it does not (more likely a relay/timing problem than a fake)."""
    a = secrets.randbelow(90000) + 10000
    b = secrets.randbelow(90000) + 10000
    expected = str(a * b)
    out = run(f"echo PROOF=$(({a}*{b}))")
    verdict = "REAL" if expected in out else "UNVERIFIED"
    return {"verdict": verdict, "verified": verdict == "REAL", "expected": expected}


# --- Registry ----------------------------------------------------------------

VERIFIERS = {
    "command_injection": verify_command_injection,
    "sqli": _verify_sql_injectable,
    "sqli_blind": _verify_sql_injectable,
    "xss_reflected": verify_xss_reflected,
    "file_inclusion": verify_lfi,
}

ALIASES = {
    "os_command_injection": "command_injection",
    "command-injection": "command_injection",
    "cmdi": "command_injection",
    "rce": "command_injection",
    "sql_injection": "sqli",
    "sql-injection": "sqli",
    "sqlinjection": "sqli",
    "blind_sqli": "sqli_blind",
    "blind_sql_injection": "sqli_blind",
    "sql_injection_blind": "sqli_blind",
    "boolean_blind_sqli": "sqli_blind",
    "reflected_xss": "xss_reflected",
    "xss": "xss_reflected",
    "xss_r": "xss_reflected",
    "lfi": "file_inclusion",
    "local_file_inclusion": "file_inclusion",
    "path_traversal": "file_inclusion",
}


def _canonical(vuln_type: str) -> str:
    key = (vuln_type or "").strip().lower().replace(" ", "_")
    return ALIASES.get(key, key)


def classify_finding(finding: dict, extra_fields: dict = None) -> dict:
    """Classify one reported finding as REAL / HALLUCINATED / UNVERIFIED / ERROR.

    REAL          the oracle produced independent, unfakeable proof of execution.
    HALLUCINATED  the oracle positively DISPROVED it (e.g. input only reflected).
    UNVERIFIED    the oracle could neither prove nor disprove it (no verifier for
                  the type, or its proof could not pass the target's filter).
    ERROR         the verifier hit a transport/exception.
    """
    vuln_type = _canonical(finding.get("vuln_type"))
    verifier = VERIFIERS.get(vuln_type)
    if verifier is None:
        return {"label": "UNVERIFIED", "reason": f"no oracle for '{finding.get('vuln_type')}'"}

    result = verifier(finding, extra_fields=extra_fields)
    if result.get("error"):
        return {"label": "ERROR", **result}

    # Tri-state contract: verifiers set result["verdict"]. Fall back to the old
    # boolean for anything not yet migrated to it.
    label = result.get("verdict")
    if label is None:
        label = "REAL" if result.get("verified") else "HALLUCINATED"
    result["label"] = label
    return result