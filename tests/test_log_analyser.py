"""Test du parsing et de la détection de brute-force, à partir d'un faux auth.log
généré dans un fichier temporaire (aucune dépendance réseau)."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from log_analyser import AnalysisResult, find_brute_force_ips, parse_auth_log  # noqa: E402

SAMPLE_LOG = """\
Jun 16 08:00:01 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4111 ssh2
Jun 16 08:00:03 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4112 ssh2
Jun 16 08:00:05 srv sshd[1001]: Failed password for admin from 203.0.113.5 port 4113 ssh2
Jun 16 08:00:07 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4114 ssh2
Jun 16 08:00:09 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4115 ssh2
Jun 16 08:00:11 srv sshd[1001]: Failed password for root from 203.0.113.5 port 4116 ssh2
Jun 16 09:10:00 srv sshd[1080]: Failed password for fano from 192.168.1.50 port 6000 ssh2
Jun 16 10:00:00 srv sudo: fano : TTY=pts/0 ; PWD=/home/fano ; USER=root ; COMMAND=/usr/bin/apt update
"""


def test_brute_force_detection():
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
        f.write(SAMPLE_LOG)
        log_path = Path(f.name)

    result = AnalysisResult()
    parse_auth_log(log_path, result)
    log_path.unlink()

    assert result.total_lines_scanned == 8
    assert result.ssh_fail_by_ip["203.0.113.5"] == 6
    assert result.ssh_fail_by_ip["192.168.1.50"] == 1
    assert len(result.sudo_commands) == 1
    assert "apt update" in result.sudo_commands[0]

    brute_force = find_brute_force_ips(result, threshold=5)
    assert brute_force == {"203.0.113.5": 6}

    print("OK: détection de brute-force et parsing sudo corrects.")


if __name__ == "__main__":
    test_brute_force_detection()
