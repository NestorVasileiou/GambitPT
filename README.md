# GambitPT — LLM-based Web Application Penetration Testing

MSc thesis (University of Piraeus). An LLM-driven agent is given an arsenal of
pentest tools, chooses and runs them against an **authorized** target, and
verifies every claimed finding against ground truth with an independent "oracle"
— to measure and reduce hallucinated exploits. A desktop GUI drives the agent,
streams its work live, shows the oracle's verdicts, and can open a shell on a
verified command injection.

> **Authorized use only.** Point this at systems you own or are explicitly
> permitted to test (your own lab, DVWA, a HackTheBox machine, etc.).

## Requirements

- **OS:** Kali Linux is the intended environment — it already ships every system
  tool below. Any Linux works too, provided those tools are installed (the GUI
  reports which are missing on startup). A graphical desktop is required (the GUI
  is a Qt window).
- **Python:** 3.11+ with `venv`.
- **Python packages:** see `requirements.txt` (`litellm`, `PySide6`, `requests`,
  `python-dotenv`, `tenacity`).
- **System tools** (used by the agent / GUI, not installable via pip):
  `openvpn`, `sqlmap`, `ffuf`, `gobuster`, `nmap`, `curl`, `iproute2` (`ip`),
  and a terminal emulator (`qterminal`, `xterm`, …). All preinstalled on Kali.
- **An LLM API key** for your chosen provider (OpenAI, Anthropic, Gemini, Groq,
  or a local Ollama endpoint).

## Installation

On Kali (the system tools are already present):

```bash
git clone <repo-url>
cd llm-pentest
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python gambitpt.py
```

On another Linux distribution, also install the system tools first, e.g. on
Debian/Ubuntu:

```bash
sudo apt install openvpn sqlmap ffuf gobuster nmap curl iproute2 xterm
```

(The GUI's startup **preflight check** lists anything still missing and prints
the install command for your package manager. It never installs anything itself.)

## A target to test against (DVWA)

The development/evaluation target is DVWA, run in Docker:

```bash
docker run --rm -it -p 8080:80 vulnerables/web-dvwa
```

Then use `http://localhost:8080` as the Target. The GUI auto-detects DVWA and
logs in at security level `low` for convenience; any other target uses a generic
session.

## Usage

1. Run `python gambitpt.py`.
2. **Target** — the base URL of the authorized target (e.g. `http://localhost:8080`).
3. **Provider / Model / API key** — pick a provider, press **Fetch** to pull its
   real model list (or type a model string), and paste your key.
4. **Guidance (advanced, optional)** — leave empty for autonomous mode; or point
   the agent at a specific parameter, link, or vulnerability type.
5. **Run** — the agent's activity streams live; findings fill the table with the
   oracle's verdict (REAL / HALLUCINATED / UNVERIFIED).
6. **VPN** — for a target that needs it (e.g. HackTheBox), Browse to a `.ovpn`
   file and press **Connect**; `LHOST` is filled from `tun0` automatically.
7. **open shell** — on a REAL command injection, opens an interactive shell in a
   new terminal: a reverse shell when `LHOST` is set, otherwise a webshell.

## Structure

- `gambitpt.py` — desktop GUI (drives the agent, oracle, and exploit modules)
- `splash.py`   — retro startup splash screen (cosmetic)
- `run.py`      — target setup (DVWA login / generic session) and goal building
- `agent/`      — ReAct loop, LLM client (LiteLLM), prompts
- `tools/`      — the arsenal (http_request, run_command, report_finding)
- `oracle/`     — independent verification of claimed findings
- `exploit/`    — webshell and reverse shell primitives
- `eval/`       — trials runner + scoring
- `logs/`       — per-run transcripts (JSON)
- `thesis/`     — the written thesis
- `papers/`     — references

## Author & License

Created by **Nestor Vasileiou** as an MSc thesis at the University of Piraeus.
The Software is the property of the author. Non-commercial use and derivative
works are permitted **only** with visible credit to the author kept intact in
every rebuild. Commercial use requires the author's prior written permission and
a separate agreement — see [LICENSE](LICENSE).