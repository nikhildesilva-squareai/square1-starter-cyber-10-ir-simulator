"""
Incident Response Simulator — CLI entry point.

Runs the full IR pipeline over the synthetic artifacts in dataset/:
  load_artifacts -> extract_iocs -> build_timeline -> (your report writer)
then reconciles the result against dataset/ground_truth.json so you can see how
many IOCs and phases you recovered.

  python cli.py            # analyse dataset/ and print the reconstruction

Blue-team / defensive use only. This reads the bundled synthetic logs; it does
not touch any host or the network. Run `python generate_dataset.py` from the
project root first so dataset/ is populated.
"""
from __future__ import annotations

import json
import os

from irkit import load_artifacts, extract_iocs, build_timeline

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "dataset")

# source name -> filename on disk
SOURCES = {
    "auth": "auth.log",
    "access": "access.log",
    "process": "process.log",
    "network": "network.log",
    "file": "file.log",
}


def read_sources() -> dict[str, list[str]]:
    """Read each dataset log into a list of lines, keyed by source name."""
    out = {}
    for name, fn in SOURCES.items():
        path = os.path.join(DATA, fn)
        if not os.path.exists(path):
            raise SystemExit(
                f"Missing {path}. Run `python generate_dataset.py` from the "
                f"project root first."
            )
        with open(path, encoding="utf-8") as f:
            out[name] = [ln.rstrip("\n") for ln in f]
    return out


def load_ground_truth() -> dict:
    with open(os.path.join(DATA, "ground_truth.json"), encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    lines_by_source = read_sources()

    # --- the pipeline you implement in irkit/ ---
    events = load_artifacts(lines_by_source)
    iocs = extract_iocs(events)
    timeline = build_timeline(events, iocs)

    print("=== Recovered IOCs ===")
    for k, v in iocs.items():
        print(f"  {k:24s}: {v}")

    print("\n=== Reconstructed timeline ===")
    for p in timeline:
        print(f"  {p.get('time','?'):20s} {p.get('phase','?')}")

    # --- self-grade against the answer key ---
    gt = load_ground_truth()
    gt_iocs = gt["iocs"]
    recovered = sum(
        1 for k in ("attacker_ip", "compromised_account",
                    "malicious_process", "exfil_destination_ip")
        if iocs.get(k) == gt_iocs.get(k)
    )
    gt_phases = {t["phase"] for t in gt["timeline"]}
    got_phases = {p.get("phase") for p in timeline}
    print(f"\nIOCs recovered vs ground truth   : {recovered}/4")
    print(f"phases recovered vs ground truth : {len(gt_phases & got_phases)}/{len(gt_phases)}")
    print("\nNow write INCIDENT_REPORT.md: exec summary, timeline, IOC table, "
          "and containment/eradication/recovery mapped to NIST 800-61 / PICERL.")


if __name__ == "__main__":
    main()
