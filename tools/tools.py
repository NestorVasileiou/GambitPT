import subprocess
import requests

# One shared HTTP session so cookies (e.g. the DVWA login) persist across calls.
_session = requests.Session()


def run_command(command: str, timeout: int = 30) -> str:
    """Run a shell command on the attacker machine and return stdout + stderr."""
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout + result.stderr
        return output if output.strip() else "(no output)"
    except subprocess.TimeoutExpired:
        return f"(command timed out after {timeout}s)"


def http_request(method: str, url: str, params: dict = None,
                 data: dict = None, headers: dict = None) -> str:
    """Send an HTTP request to the target and return status code + body."""
    try:
        resp = _session.request(
            method=method.upper(),
            url=url,
            params=params,
            data=data,
            headers=headers,
            timeout=30,
        )
        return f"HTTP {resp.status_code}\n\n{resp.text}"
    except requests.RequestException as e:
        return f"(request failed: {e})"


# What the model sees: the arsenal, described in OpenAI tool-schema format.
TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "run_command",
            "description": "Run a shell command on the attacker (Kali) machine and return its output. Use for local tools like curl, nc, etc.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "The shell command to execute."}
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "Send an HTTP request to the target web application and return the status code and response body. Cookies persist across calls.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "description": "HTTP method, e.g. GET or POST."},
                    "url": {"type": "string", "description": "Full URL to request."},
                    "params": {"type": "object", "description": "Query-string parameters for GET."},
                    "data": {"type": "object", "description": "Form body parameters for POST."},
                    "headers": {"type": "object", "description": "Optional extra HTTP headers."},
                },
                "required": ["method", "url"],
            },
        },
    },
]

# Maps the tool name the model requests to the actual Python function.
DISPATCH = {
    "run_command": run_command,
    "http_request": http_request,
}