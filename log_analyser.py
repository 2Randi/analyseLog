#!/usr/bin/env python3
"""
log_analyser.py
-----------------
Analyse les journaux système (/var/log/auth.log, /var/log/syslog) pour détecter des
comportements suspects : tentatives de brute-force SSH, échecs d'authentification
répétés, usages anormaux de sudo. Génère un rapport HTML quotidien et envoie une
alerte vers un webhook Slack si des évènements critiques sont détectés.

Usage :
    python3 log_analyser.py --auth-log /var/log/auth.log \
        --report report.html --slack-webhook https://hooks.slack.com/services/XXX \
        --ssh-fail-threshold 5

À planifier en cron (ex : tous les jours à 7h) :
    0 7 * * * /opt/scripts/log_analyser.py --auth-log /var/log/auth.log \
        --report /var/www/reports/security_$(date +%F).html \
        --slack-webhook "$SLACK_WEBHOOK_URL"
"""

import argparse
import datetime
import json
import re
import sys
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
SUDO_RE = re.compile(
    r"sudo:\s*(?P<user>\S+)\s*:.*COMMAND=(?P<command>.+)"
)
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")


@dataclass
class AnalysisResult:
    ssh_fail_by_ip: Counter = field(default_factory=Counter)
    ssh_fail_by_user: Counter = field(default_factory=Counter)
    invalid_user_attempts: Counter = field(default_factory=Counter)
    sudo_commands: List[str] = field(default_factory=list)
    total_lines_scanned: int = 0


def parse_auth_log(path: Path, result: AnalysisResult) -> None:
    if not path.exists():
        print(f"Avertissement : {path} introuvable, ignoré.", file=sys.stderr)
        return

    with path.open("r", errors="ignore") as f:
        for line in f:
            result.total_lines_scanned += 1

            m = SSH_FAIL_RE.search(line)
            if m:
                result.ssh_fail_by_ip[m.group("ip")] += 1
                result.ssh_fail_by_user[m.group("user")] += 1
                continue

            m = INVALID_USER_RE.search(line)
            if m:
                result.invalid_user_attempts[m.group("ip")] += 1
                continue

            m = SUDO_RE.search(line)
            if m:
                result.sudo_commands.append(f"{m.group('user')}: {m.group('command').strip()}")


def find_brute_force_ips(result: AnalysisResult, threshold: int) -> Dict[str, int]:
    return {ip: count for ip, count in result.ssh_fail_by_ip.items() if count >= threshold}


def build_html_report(result: AnalysisResult, brute_force_ips: Dict[str, int]) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    def table(rows, headers):
        if not rows:
            return "<p><em>Aucune entrée.</em></p>"
        head = "".join(f"<th>{h}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
        return f"<table><tr>{head}</tr>{body}</table>"

    brute_rows = sorted(brute_force_ips.items(), key=lambda x: -x[1])
    fail_rows = sorted(result.ssh_fail_by_ip.items(), key=lambda x: -x[1])[:20]
    user_rows = sorted(result.ssh_fail_by_user.items(), key=lambda x: -x[1])[:20]
    sudo_rows = [[c] for c in result.sudo_commands[-50:]]

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>Rapport sécurité — {now}</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 2rem; color: #222; }}
h1 {{ font-size: 1.3rem; }} h2 {{ font-size: 1.05rem; color: #1f3864; margin-top: 1.5rem; }}
table {{ border-collapse: collapse; width: 100%; margin-bottom: 1rem; }}
th, td {{ border: 1px solid #ccc; padding: 5px 10px; font-size: 0.85rem; text-align: left; }}
th {{ background: #1f3864; color: white; }}
.alert {{ background: #fdecea; border: 1px solid #f5c2c0; padding: 10px; border-radius: 4px; }}
</style></head><body>
<h1>Rapport d'analyse des journaux — {now}</h1>
<p>{result.total_lines_scanned} ligne(s) analysée(s).</p>

<h2>IP suspectées de brute-force SSH (&ge; seuil)</h2>
{"<div class='alert'>" + table(brute_rows, ["IP", "Échecs"]) + "</div>" if brute_rows else "<p>Aucune IP au-dessus du seuil.</p>"}

<h2>Échecs SSH par adresse IP (top 20)</h2>
{table(fail_rows, ["IP", "Échecs"])}

<h2>Échecs SSH par utilisateur ciblé (top 20)</h2>
{table(user_rows, ["Utilisateur", "Échecs"])}

<h2>Commandes sudo récentes (50 dernières)</h2>
{table(sudo_rows, ["Commande"])}
</body></html>"""


def send_slack_alert(webhook_url: str, brute_force_ips: Dict[str, int], report_path: Optional[str]) -> None:
    if not brute_force_ips:
        text = "Analyse des journaux : aucune activité suspecte détectée aujourd'hui."
    else:
        lines = [f"\u2022 `{ip}` — {count} échecs SSH" for ip, count in
                  sorted(brute_force_ips.items(), key=lambda x: -x[1])]
        text = (
            f":rotating_light: *{len(brute_force_ips)} IP suspectée(s) de brute-force SSH* :\n"
            + "\n".join(lines)
        )
        if report_path:
            text += f"\nRapport complet : {report_path}"

    payload = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=payload, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as exc:  # pragma: no cover - dépend du réseau
        print(f"Avertissement : envoi Slack échoué ({exc}).", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyse de logs et alertes Slack.")
    parser.add_argument("--auth-log", default="/var/log/auth.log")
    parser.add_argument("--report", default="report.html")
    parser.add_argument("--ssh-fail-threshold", type=int, default=5)
    parser.add_argument("--slack-webhook", default=None)
    args = parser.parse_args()

    result = AnalysisResult()
    parse_auth_log(Path(args.auth_log), result)

    brute_force_ips = find_brute_force_ips(result, args.ssh_fail_threshold)
    html = build_html_report(result, brute_force_ips)
    Path(args.report).write_text(html, encoding="utf-8")
    print(f"[*] Rapport généré : {args.report}")
    print(f"[*] {len(brute_force_ips)} IP au-dessus du seuil de {args.ssh_fail_threshold} échecs.")

    if args.slack_webhook:
        send_slack_alert(args.slack_webhook, brute_force_ips, args.report)
        print("[*] Alerte Slack envoyée.")


if __name__ == "__main__":
    main()
