# Environment (for reproducibility)

- Host OS: Windows 11
- Hypervisor: I will add this (VMware / VirtualBox + version).
- VM: Kali Linux 2026.3 (rolling), 4 GB RAM, 4 CPU cores, 80 GB disk.
- Python: 3.14.8
- Docker: docker.io, version 28.5.2+dfsg4.
- DVWA: vulnerables/web-dvwa:latest, DVWA v1.10, on http://localhost:8080 (security: Low).
  Image digest: sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
- LLM backend: provider-agnostic (via LiteLLM). I develop on Google Gemini (free tier) for now, and I keep Claude as an option for the final runs. I will record the exact model strings as I use them.
- Dev LLM: I use anthropic/claude-haiku-5-5 via LiteLLM (cheapest Claude; Gemini free tier was unavailable/overloaded for a new account).