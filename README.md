# LLM-based Web Application Penetration Testing

MSc thesis (University of Piraeus). An LLM-driven agent is given an arsenal of pentest tools, chooses and runs them against an authorized lab target (DVWA), and verifies every claimed finding against ground truth — to measure and reduce hallucinated exploits.

## Structure
- agent/  — ReAct loop, Claude client, prompts
- tools/  — arsenal (http_request, run_command, ffuf, sqlmap)
- oracle/ — verification of claimed findings
- logs/   — per-run transcripts (JSON)
- eval/   — trials runner + scoring
- thesis/ — the written thesis
- papers/ — references