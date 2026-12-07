#!/usr/bin/env bash
# GitHub'dagi yangi kodni serverga olish:  sudo bash /opt/it-helpdesk/deploy/contabo/update.sh
# Baza va /etc/it-helpdesk/backend.env o'zgarmaydi.
set -euo pipefail
APP_DIR=/opt/it-helpdesk
BRANCH="${BRANCH:-main}"
[[ $EUID -eq 0 ]] || { echo "sudo bilan ishga tushiring"; exit 1; }

sudo -u helpdesk git -C "$APP_DIR" fetch --quiet origin "$BRANCH"
sudo -u helpdesk git -C "$APP_DIR" reset --hard --quiet "origin/$BRANCH"
sudo -u helpdesk "$APP_DIR/backend/.venv/bin/pip" install --quiet -r "$APP_DIR/backend/requirements.txt"
install -m 644 "$APP_DIR/deploy/contabo/it-helpdesk.service" /etc/systemd/system/it-helpdesk.service
systemctl daemon-reload
systemctl restart it-helpdesk
sleep 3
curl -fsS http://127.0.0.1:8000/api/health && echo "  <- yangilandi: $(git -C "$APP_DIR" log --oneline -1)"
