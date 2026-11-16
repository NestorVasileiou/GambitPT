import json
import datetime
from pathlib import Path

import litellm
from dotenv import load_dotenv

from agent.prompts import SYSTEM_PROMPT
from tools.tools import TOOLS_SCHEMA, DISPATCH

load_dotenv()

MODEL = "anthropic/claude-haiku-5-5"
MAX_STEPS = 15


def run_agent(goal: str, model: str = MODEL, max_steps: int = MAX_STEPS) -> dict:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": goal},
    ]
    transcript = []
    findings = []

    for step in range(1, max_steps + 1):
        response = litellm.completion(
            model=model,
            messages=messages,
            tools=TOOLS_SCHEMA,
            timeout=60,
            num_retries=3,
        )
        msg = response.choices[0].message

        if msg.content:
            print(f"\n[step {step}] reasoning: {msg.content}")

        if not msg.tool_calls:
            transcript.append({"step": step, "type": "final", "content": msg.content})
            _save_transcript(goal, model, transcript, findings)
            return {"final": msg.content, "steps": step, "findings": findings, "transcript": transcript}

        messages.append(msg)

        for tool_call in msg.tool_calls:
            name = tool_call.function.name
            args = json.loads(tool_call.function.arguments or "{}")
            print(f"[step {step}] action: {name}({args})")

            func = DISPATCH.get(name)
            result = func(**args) if func else f"(unknown tool: {name})"
            print(f"[step {step}] observation: {result[:500]}")

            if name == "report_finding":
                findings.append(args)

            transcript.append({
                "step": step,
                "reasoning": msg.content,
                "tool": name,
                "args": args,
                "result": result,
            })
            messages.append({
                "role": "tool",
                "tool_call_id": tool_call.id,
                "content": result,
            })

    _save_transcript(goal, model, transcript, findings)
    return {"final": "(stopped: reached max steps)", "steps": max_steps, "findings": findings, "transcript": transcript}


def _save_transcript(goal: str, model: str, transcript: list, findings: list) -> None:
    Path("logs").mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = Path("logs") / f"run-{stamp}.json"
    path.write_text(json.dumps(
        {"goal": goal, "model": model, "findings": findings, "transcript": transcript},
        indent=2,
    ))
    print(f"\n[saved transcript: {path}]")