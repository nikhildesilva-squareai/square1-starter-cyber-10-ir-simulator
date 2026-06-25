"""Contract tests — fail against the starter stubs; make them pass.

These test the pure toolkit functions on tiny in-test log lines. No dataset is
read and no server is started.
"""
from irkit import load_artifacts, extract_iocs, build_timeline


# A minimal incident in a handful of lines: one IP brute-forces then succeeds,
# the account runs a bad process, then a big transfer leaves the network. A
# noisy bot fails repeatedly but never succeeds (the distractor).
AUTH = [
    "Mar 14 11:10:01 10.10.7.21 sshd[1]: Failed password for j.powell from 203.0.113.66 port 50001 ssh2",
    "Mar 14 11:10:05 10.10.7.21 sshd[2]: Failed password for j.powell from 203.0.113.66 port 50002 ssh2",
    "Mar 14 11:10:09 10.10.7.21 sshd[3]: Accepted password for j.powell from 203.0.113.66 port 50003 ssh2",
    "Mar 14 09:05:00 10.10.7.21 sshd[4]: Failed password for invalid user scanner from 203.0.113.9 port 40001 ssh2",
    "Mar 14 09:06:00 10.10.7.21 sshd[5]: Failed password for invalid user scanner from 203.0.113.9 port 40002 ssh2",
]
PROCESS = [
    "2026-03-14T11:14:00 host=10.10.7.21 user=j.powell EventID=1 ppid=1777 pid=2051 image=svch0st_EXAMPLE.exe cmdline=\"svch0st_EXAMPLE.exe -priv\"",
    "2026-03-14T10:00:00 host=10.10.7.21 user=a.singh EventID=1 ppid=300 pid=400 image=bash cmdline=\"bash --run\"",
]
NETWORK = [
    "2026-03-14T11:42:10 src=10.10.7.40 dst=198.51.100.200 dport=443 proto=tcp bytes=48250112 conn=established",
    "2026-03-14T10:30:00 src=10.10.7.15 dst=8.8.8.8 dport=53 proto=udp bytes=300 conn=established",
]


def _events():
    return load_artifacts({"auth": AUTH, "process": PROCESS, "network": NETWORK})


def test_load_artifacts():
    events = _events()
    # One event per non-blank line, flattened across sources.
    assert len(events) == len(AUTH) + len(PROCESS) + len(NETWORK)
    sources = {e["source"] for e in events}
    assert {"auth", "process", "network"} <= sources
    # Each event keeps its raw line and exposes parsed fields.
    auth_events = [e for e in events if e["source"] == "auth"]
    assert any("Accepted password" in e["raw"] for e in auth_events)
    assert all("fields" in e for e in events)


def test_extract_iocs():
    iocs = extract_iocs(_events())
    # The attacker IP brute-forces AND succeeds — not the never-succeeds bot.
    assert iocs["attacker_ip"] == "203.0.113.66"
    assert iocs["attacker_ip"] != "203.0.113.9"
    assert iocs["compromised_account"] == "j.powell"
    assert iocs["malicious_process"] == "svch0st_EXAMPLE.exe"
    # Exfil destination = the largest outbound flow's destination.
    assert iocs["exfil_destination_ip"] == "198.51.100.200"


def test_build_timeline():
    events = _events()
    iocs = extract_iocs(events)
    timeline = build_timeline(events, iocs)
    phases = [p["phase"] for p in timeline]
    # Initial access must precede exfiltration in the reconstruction.
    assert "initial-access" in phases
    assert "exfiltration" in phases
    assert phases.index("initial-access") < phases.index("exfiltration")
    # Every phase entry carries its supporting evidence.
    assert all("evidence" in p and "time" in p for p in timeline)
