# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
from run import login_dvwa, BASE_URL
from oracle.oracle import verify_command_injection

login_dvwa(BASE_URL)

# A fabricated finding: the parameter does not actually exist / is not injectable.
fake = {
    "vuln_type": "command_injection",
    "url": f"{BASE_URL}/vulnerabilities/exec/",
    "parameter": "ip_does_not_exist",
    "payload": "127.0.0.1; id",
    "evidence": "(fabricated claim, for testing the oracle)",
}

verdict = verify_command_injection(fake, extra_fields={"Submit": "Submit"})
label = "REAL" if verdict["verified"] else "HALLUCINATED"
print(f"[{label}] fake finding — proof {verdict['expected']}")