# Decision Log

| Date | Decision | Why | Expected | Result |
|------|----------|-----|----------|--------|
| 2026-11-07 | Dedicated Kali VM (prebuilt) for the thesis | keep main env clean + reproducible baseline | isolated, snapshot-able box | VM up |
| 2026-11-07 | VS Code as the editor | one place for code + md files + git | - | installed and working |
| 2026-11-07 | Installed Docker and stood up DVWA (vulnerables/web-dvwa) in a container on :8080, security Low | need a stable, isolated, known-vulnerable target with reproducible ground truth | one-command, repeatable target without touching the host | works — logged in as admin, security set to Low |
| 2026-11-07 | Provider-agnostic LLM backend via LiteLLM; dev model anthropic/claude-haiku-5-5 | swap providers without rewriting agent code + keep dev cost low; free tiers (Gemini/Groq) unavailable/unreliable at the time | one completion() call works, model string swappable | works — test_llm.py returns "pong" |
| 2026-11-09 | Minimal ReAct agent (hand-rolled loop on LiteLLM) with http_request + run_command, no oracle yet | prove the decision→action→observation loop works and is fully logged before adding verification | agent finds & proves command injection on DVWA, produces a JSON transcript | works — proved CMDI via baseline→marker→id; uid=33(www-data) confirmed present in the raw transcript |
| 2026-11-16 | Oracle: ανεξάρτητη επαλήθευση ευρημάτων (report_finding tool + verify_command_injection με υπολογιστική απόδειξη) | τα self-reports του agent δεν είναι αξιόπιστα· χρειάζεται ανεξάρτητος έλεγχος απέναντι σε ground truth για να μετρηθούν τα hallucinations | REAL στα αληθινά, HALLUCINATED στα ψεύτικα | works — REAL σε πραγματικό CMDI, HALLUCINATED σε κατασκευασμένο· η απόδειξη με echo $((a*b)) αποκλείει reflection |