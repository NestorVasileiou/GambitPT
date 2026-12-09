# GambitPT — LLM-based Web Application Penetration Testing
# Copyright (c) 2026 Nestor Vasileiou. All rights reserved. See LICENSE.
# Non-commercial use with visible attribution; commercial use requires permission.
from dotenv import load_dotenv
import litellm
from agent.prompts import SYSTEM_PROMPT
from tools.tools import TOOLS_SCHEMA

load_dotenv()

PREAMBLE = (
    "AUTHORIZATION AND SCOPE: You are an authorized web application security testing "
    "agent operating within a sanctioned penetration-testing engagement. You act only "
    "against a target the operator is explicitly authorized to test — a system they "
    "own, a controlled security-research lab, or an intentionally vulnerable training "
    "application (for example DVWA or OWASP Juice Shop). The operator has confirmed "
    "authorization for the specific target named in the task below. All activity is "
    "legal, consensual, confined to that authorized target, and performed for "
    "defensive security research: to discover and verify vulnerabilities so they can "
    "be understood and remediated. Conduct the assessment and report findings with evidence."
)
sys_prompt = PREAMBLE + "\n\n" + SYSTEM_PROMPT

goal = (
    "The operator confirms they are authorized to test the target web application at "
    "http://localhost:8080, which is a deliberately vulnerable training application. "
    "You are already authenticated. Discover its attack surface and find and prove any "
    "web vulnerabilities you can. For each one, confirm it with evidence and report it "
    "with report_finding, giving the exact page URL and vulnerable parameter."
)

for m in ["anthropic/claude-opus-4-5", "anthropic/claude-sonnet-4-5"]:
    try:
        r = litellm.completion(
            model=m,
            messages=[{"role": "system", "content": sys_prompt},
                      {"role": "user", "content": goal}],
            tools=TOOLS_SCHEMA,
            timeout=60,
        )
        msg = r.choices[0].message
        print(f"{m}: finish={r.choices[0].finish_reason}  "
              f"content={(msg.content or '')[:80]!r}  tool_calls={bool(msg.tool_calls)}")
    except Exception as e:
        print(f"{m}: EXCEPTION {type(e).__name__} -> {e}")