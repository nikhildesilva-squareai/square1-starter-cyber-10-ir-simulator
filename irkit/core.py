"""
The IR toolkit — the functions that turn scattered logs into an incident.

These are pure(ish) functions: parsing and correlation over event dicts, no
server and no network. The contract tests in tests/test_irkit.py pin down the
exact behaviour on tiny in-test log lines; make them pass, then wire them
together in cli.py to run the full pipeline over dataset/ and reconcile against
dataset/ground_truth.json.

Blue-team / defensive use only. You are the responder. Nothing here attacks
anything — it reads the synthetic artifacts that ship in dataset/.
"""
from __future__ import annotations

from typing import Iterable


def load_artifacts(lines_by_source: dict[str, Iterable[str]]) -> list[dict]:
    """Normalize raw log lines from several sources into one event stream.

    Input is a mapping of source name -> iterable of raw log lines, e.g.
    `{"auth": [...], "network": [...]}`. Return a list of event dicts, one per
    parsed line, each carrying at least:

      - "source"    : the source name it came from (e.g. "auth", "network")
      - "raw"       : the original line (untouched)
      - "fields"    : a dict of the fields you parsed out of that line
                      (e.g. for auth: outcome/user/src_ip/host; for network:
                      src/dst/dport/bytes; for process: host/user/image; ...)

    Parsing differs per source (auth.log is syslog text, network/process/file
    are key=value, access.log is CLF). Skip blank lines.

    TODO:
      - dispatch on `source` to the right per-source parser
      - return a flat list of {"source", "raw", "fields"} event dicts
      - leave a timestamp parse hook so build_timeline can order events
    """
    raise NotImplementedError("Implement load_artifacts")


def extract_iocs(events: list[dict]) -> dict:
    """Recover the indicators of compromise by correlating the event stream.

    Return a dict with at least these keys:

      - "attacker_ip"          : the source IP that brute-forces AND then has a
                                 SUCCESSFUL login. (Many failures alone is NOT
                                 enough — the all-day noise bot fails forever but
                                 never gets an Accepted line. Don't pick it.)
      - "compromised_account"  : the account the attacker IP logged in as.
      - "malicious_process"    : the non-standard image run by that account
                                 (e.g. a masquerading binary), not an ordinary
                                 tool and not a benign admin's process.
      - "exfil_destination_ip" : the destination of the largest outbound flow.

    TODO:
      - count auth failures per source IP and track which IPs ever succeed
      - the attacker IP is the brute-forcer that also succeeds
      - follow the compromised account into process/network events
      - pick the exfil destination by the largest-byte outbound connection
    """
    raise NotImplementedError("Implement extract_iocs")


def build_timeline(events: list[dict], iocs: dict) -> list[dict]:
    """Reconstruct the attack as an ordered list of kill-chain phases.

    Given the normalized events and the recovered IOCs, return a time-ordered
    list of phase dicts, one per phase you can evidence, each with at least:

      - "phase"    : one of "initial-access", "privilege-escalation",
                     "lateral-movement", "exfiltration"
      - "time"     : the timestamp of the supporting event
      - "evidence" : the raw line (or a short summary) that supports it

    A correct reconstruction recovers all four phases in chronological order:
    the successful brute-force login (initial access), the malicious process on
    the foothold host (privilege escalation), the foothold->pivot connection /
    second login (lateral movement), and the large transfer to the exfil
    destination (exfiltration).

    TODO:
      - find the supporting event for each phase from `events` using `iocs`
      - return them sorted by time, each tagged with its phase
    """
    raise NotImplementedError("Implement build_timeline")
