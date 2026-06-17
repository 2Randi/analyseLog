# Log Analyser & Slack Alert Bot

Script Python qui analyse `/var/log/auth.log` (et peut être étendu à `syslog`) pour
détecter des comportements suspects (brute-force SSH, utilisateurs invalides, usage de
sudo), génère un rapport HTML quotidien et envoie une alerte sur un webhook **Slack**
si des évènements critiques sont détectés.

## Fonctionnalités

- Détection de brute-force SSH par seuil configurable (nombre d'échecs / IP)
- Suivi des comptes ciblés et des tentatives sur des utilisateurs invalides
- Historique des commandes `sudo` récentes
- Rapport HTML autonome (aucune dépendance externe pour l'affichage)
- Alerte Slack via webhook entrant (`incoming-webhook`)

## Utilisation

```bash
python3 log_analyser.py \
  --auth-log /var/log/auth.log \
  --report /var/www/reports/security_$(date +%F).html \
  --ssh-fail-threshold 5 \
  --slack-webhook "$SLACK_WEBHOOK_URL"
```

## Planification (cron)

```cron
0 7 * * * /opt/scripts/log_analyser.py --auth-log /var/log/auth.log --report /var/www/reports/security_$(date +\%F).html --slack-webhook "$SLACK_WEBHOOK_URL" >> /var/log/log_analyser.log 2>&1
```

## Tests

Le parsing et la détection de brute-force sont testés hors ligne, sur un faux journal
simulant une attaque (aucun accès réseau ni serveur Slack requis) :

```bash
python3 tests/test_log_analyser.py
```

## Limites connues

- Le format des lignes attendu est celui de syslog/rsyslog classique (Debian/Ubuntu).
  Sur un système utilisant `journald` uniquement, exportez d'abord avec
  `journalctl -u ssh > auth.log`.
- Pas de mémorisation d'état entre deux exécutions : chaque lancement analyse
  l'intégralité du fichier fourni (à combiner avec `logrotate` pour une analyse
  glissante quotidienne).
