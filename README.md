# Incident Response Simulator — Square 1 AI starter

**Part of [Square 1 AI](https://square1-tutor.vercel.app) · Cybersecurity · Project 10.**

✅ **Data included.** The dataset is committed in [`dataset/`](dataset/) and is the **same standardized dataset every learner uses** — so results are comparable. It is 100% synthetic and Square 1-owned (no third-party or personal data). You can also download it as a single file from the project page on Square 1.

🛡️ **Defensive & self-contained.** The core task runs offline on the included synthetic data (or a bundled local app on `127.0.0.1`) — no live targets, cloud, or network needed, and **no answer key ships**. All techniques are for **authorized testing on the provided material only**. The named heavy tool is a **stretch goal**.

MIT licensed — fork it, build on it, put it in your portfolio.

---

# Incident Response Simulator — starter

Starter for Square 1 AI **Cybersecurity · Project 10**. Reconstruct one synthetic intrusion from scattered telemetry, recover the IOCs and the attacker's timeline, and write the incident report leadership can act on.

> 🔒 **Defensive / blue-team only.** This is a self-contained, offline DFIR lab. You are the *responder* — there's nothing to exploit and no host to touch. Every indicator is **obviously fake** (reserved documentation/private IP ranges, a non-routable EXAMPLE C2). Analyse only the artifacts in `dataset/`; never treat these as live indicators or point any of this at a real system.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## The data
The data ships in `dataset/`: five correlated logs — `auth.log`, `access.log`, `process.log`, `network.log`, `file.log` — carrying one intrusion interleaved with a benign-noise baseline, plus `ground_truth.json` (the answer key you grade yourself against). It's **synthetic, Square 1-owned, free**. See `dataset/data_dictionary.md`. Generate it from the project root with `python generate_dataset.py` (numpy + stdlib, seed 42).

## Your task
Three tests define the contract — they fail until you implement the stubs in `irkit/core.py`:
```bash
pytest -q
```
- `test_load_artifacts` — parse raw lines from several sources into one normalized event stream.
- `test_extract_iocs` — recover the attacker IP (the brute-forcer that *also* succeeds — **not** the never-succeeds noise bot), the compromised account, the malicious process, and the exfil destination.
- `test_build_timeline` — stitch the events into the ordered kill chain (initial access → … → exfiltration).

Then run the pipeline end to end:
```bash
python cli.py            # analyse dataset/ and reconcile against ground_truth.json
```
1. **Ingest** all five logs into one event stream.
2. **Extract IOCs** by correlation, keeping the noisy bot and the legit admin out.
3. **Reconstruct** the four-phase timeline, mapped to NIST 800-61 / SANS PICERL and MITRE ATT&CK.
4. **Report** — write `INCIDENT_REPORT.md`: exec summary, timeline, IOC table, and containment/eradication/recovery, then state how many IOCs and phases you recovered vs ground truth.

Full brief, rubric, and references are on your Square 1 project page. MIT licensed.
