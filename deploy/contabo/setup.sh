#!/usr/bin/env bash
# IT Help Desk backend — Contabo VPS (Ubuntu 24.04) ga birinchi marta o'rnatish.
#
#   sudo bash setup.sh <api-domen> <sayt-manzili> [--set-demo-password]
#   misol: sudo bash setup.sh api.77-216-186-171.sslip.io https://it-helpdesk-bexruz.netlify.app
#
# Nima qiladi:
#   1) Python 3.12, git, sqlite3, Caddy (HTTPS uchun) o'rnatadi; faqat 22, 80, 443 portlar ochiq qoladi
#   2) kodni /opt/it-helpdesk ga yuklaydi, alohida "helpdesk" tizim foydalanuvchisi nomidan ishlaydi
#   3) /etc/it-helpdesk/backend.env yaratadi: APP_SECRET, NETLIFY_PROXY_SECRET, demo parol
#   4) systemd servis (server qayta yuklansa ham backend o'zi ko'tariladi) + Caddy + kunlik zaxira nusxa
#
# Oddiy qayta ishga tushirishda mavjud .env va demo parollari o'zgarmaydi.
# --set-demo-password berilsa, demo akkauntlarning paroli so'ralgan qiymatga almashtiriladi.
set -euo pipefail

API_DOMAIN="${1:-}"
SITE_URL="${2:-}"
SET_DEMO_PASSWORD=0
if [[ "${3:-}" == "--set-demo-password" && $# -eq 3 ]]; then
  SET_DEMO_PASSWORD=1
elif [[ $# -gt 2 ]]; then
  echo "Qo'shimcha parametr: --set-demo-password"
  exit 1
fi
if [[ -z "$API_DOMAIN" || -z "$SITE_URL" ]]; then
  echo "Foydalanish: sudo bash setup.sh <api-domen> <sayt-manzili> [--set-demo-password]"
  echo "Misol:       sudo bash setup.sh api.77-216-186-171.sslip.io https://it-helpdesk-bexruz.netlify.app"
  exit 1
fi
SITE_URL="${SITE_URL%/}"
[[ "$SITE_URL" == https://* ]] || { echo "Sayt manzili https:// bilan boshlanishi kerak"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "sudo bilan ishga tushiring"; exit 1; }

REPO="${REPO:-https://github.com/Bexruz2306/IT-Help-Desk.git}"
BRANCH="${BRANCH:-main}"
APP_USER=helpdesk
APP_DIR=/opt/it-helpdesk
DATA_DIR=/var/lib/it-helpdesk
ENV_DIR=/etc/it-helpdesk
ENV_FILE="$ENV_DIR/backend.env"
BACKUP_DIR=/var/backups/it-helpdesk

step() { echo -e "\n\033[1;34m==> $*\033[0m"; }

step "1/7 Paketlar"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git python3 python3-venv python3-pip sqlite3 ufw curl gpg \
  debian-keyring debian-archive-keyring apt-transport-https
PYV=$(python3 -c 'import sys; print(sys.version_info >= (3, 12))')
if [[ "$PYV" != "True" ]]; then
  echo "Python 3.12+ kerak (hozir: $(python3 --version)). Contabo'da Ubuntu 24.04 tanlang."
  exit 1
fi
if ! command -v caddy >/dev/null; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y
  apt-get install -y caddy
fi

step "2/7 Firewall: faqat SSH, HTTP, HTTPS (8000-port tashqariga yopiq)"
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable

step "3/7 Tizim foydalanuvchisi va kod"
id "$APP_USER" &>/dev/null || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"
install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$APP_DIR" "$DATA_DIR"
install -d -m 700 "$BACKUP_DIR"
if [[ -d "$APP_DIR/.git" ]]; then
  sudo -u "$APP_USER" git -C "$APP_DIR" fetch --quiet origin "$BRANCH"
  sudo -u "$APP_USER" git -C "$APP_DIR" reset --hard --quiet "origin/$BRANCH"
else
  sudo -u "$APP_USER" git clone --quiet --branch "$BRANCH" "$REPO" "$APP_DIR"
fi
install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$APP_DIR/backend/data"

step "4/7 Python muhiti"
sudo -u "$APP_USER" python3 -m venv "$APP_DIR/backend/.venv"
sudo -u "$APP_USER" "$APP_DIR/backend/.venv/bin/pip" install --quiet --upgrade pip
sudo -u "$APP_USER" "$APP_DIR/backend/.venv/bin/pip" install --quiet -r "$APP_DIR/backend/requirements.txt"

step "5/7 Sozlamalar ($ENV_FILE)"
install -d -m 750 -g "$APP_USER" "$ENV_DIR"
NEW_ENV=0
if [[ ! -f "$ENV_FILE" ]]; then
  NEW_ENV=1
  gen() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
  DEMO_PW="Hd-$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')"
  cat > "$ENV_FILE" <<EOF
# IT Help Desk backend sozlamalari. Faqat root o'zgartiradi; servis "helpdesk" sifatida o'qiydi.
# O'zgartirgandan keyin:  sudo systemctl restart it-helpdesk
APP_ENV=production
BASE_URL=$SITE_URL
APP_SECRET=$(gen)
NETLIFY_PROXY_SECRET=$(gen)
DB_FILE=$DATA_DIR/helpdesk.db
COOKIE_SECURE=true
SESSION_IDLE_MINUTES=30
SESSION_ABSOLUTE_HOURS=8
SEED_DEMO_PASSWORD=$DEMO_PW

# Google: Console -> Authorized redirect URI = $SITE_URL/api/auth/google/callback
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=$SITE_URL/api/auth/google/callback

# Pochta (bo'sh bo'lsa xatlar $APP_DIR/backend/data/outbox/ ga yoziladi)
SMTP_HOST=
SMTP_PORT=587
SMTP_USER=
SMTP_PASS=
# MAIL_FROM=IT Help Desk <sizning@gmail.com>
EOF
fi
chown root:"$APP_USER" "$ENV_FILE"
chmod 640 "$ENV_FILE"

if [[ $SET_DEMO_PASSWORD -eq 1 ]]; then
  read -r -s -p "Barcha demo akkauntlar uchun yangi parol: " DEMO_PW
  echo
  read -r -s -p "Parolni qayta kiriting: " DEMO_PW_CONFIRM
  echo
  [[ -n "$DEMO_PW" && "$DEMO_PW" == "$DEMO_PW_CONFIRM" ]] || {
    echo "Parollar bo'sh bo'lmasligi va bir xil kiritilishi kerak"
    exit 1
  }
  [[ "$DEMO_PW" =~ ^[A-Za-z0-9._-]+$ ]] || {
    echo "Parolda faqat lotin harflari, raqamlar, nuqta, pastki chiziq va tire ishlating"
    exit 1
  }
  if ! (cd "$APP_DIR/backend" && SEED_DEMO_PASSWORD="$DEMO_PW" .venv/bin/python -c \
    'import os, sys; from app.security.password import check_password_policy; errors = check_password_policy(os.environ["SEED_DEMO_PASSWORD"]); print("; ".join(errors) if errors else ""); sys.exit(bool(errors))' \
    2>&1); then
    echo "Parol loyiha siyosatiga mos kelmadi"
    exit 1
  fi
  SEED_DEMO_PASSWORD="$DEMO_PW" python3 - "$ENV_FILE" <<'PY'
import os
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
lines = path.read_text().splitlines()
key = "SEED_DEMO_PASSWORD="
matches = [i for i, line in enumerate(lines) if line.startswith(key)]
if len(matches) != 1:
    raise SystemExit("backend.env ichida SEED_DEMO_PASSWORD qatori topilmadi yoki takrorlangan")
lines[matches[0]] = key + os.environ["SEED_DEMO_PASSWORD"]
path.write_text("\n".join(lines) + "\n")
PY
fi

step "6/7 Baza (rollar + demo foydalanuvchilar) va systemd servis"
( set -a; . "$ENV_FILE"; set +a; if [[ $SET_DEMO_PASSWORD -eq 1 ]]; then export SEED_DEMO_RESET_PASSWORDS=1; fi; cd "$APP_DIR/backend"; sudo -E -u "$APP_USER" .venv/bin/python -m app.seed )
install -m 644 "$APP_DIR/deploy/contabo/it-helpdesk.service" /etc/systemd/system/it-helpdesk.service
install -m 755 "$APP_DIR/deploy/contabo/backup.sh" /etc/cron.daily/it-helpdesk-backup
systemctl daemon-reload
systemctl enable --quiet it-helpdesk
systemctl restart it-helpdesk

step "7/7 Caddy: https://$API_DOMAIN -> 127.0.0.1:8000 (Let's Encrypt sertifikati avtomatik)"
cat > /etc/caddy/Caddyfile <<EOF
$API_DOMAIN {
	encode gzip
	reverse_proxy 127.0.0.1:8000
	log {
		output file /var/log/caddy/it-helpdesk.log {
			roll_size 10mb
			roll_keep 5
		}
	}
}
EOF
systemctl reload caddy || systemctl restart caddy

sleep 3
if curl -fsS http://127.0.0.1:8000/api/health >/dev/null; then
  echo -e "\n\033[1;32mBackend ishlayapti.\033[0m"
else
  echo -e "\n\033[1;31mBackend javob bermadi. Loglar: journalctl -u it-helpdesk -n 50\033[0m"
fi

echo
echo "------------------------------------------------------------------"
echo " Netlify -> Site configuration -> Environment variables (Scopes: Runtime ✓):"
echo "   NETLIFY_PROXY_SECRET = $(grep '^NETLIFY_PROXY_SECRET=' "$ENV_FILE" | cut -d= -f2-)"
if [[ $NEW_ENV -eq 1 && $SET_DEMO_PASSWORD -eq 0 ]]; then
  echo " Demo foydalanuvchilar paroli (admin@helpdesk.local va boshqalar):"
  echo "   $DEMO_PW"
elif [[ $SET_DEMO_PASSWORD -eq 1 ]]; then
  echo " Demo akkauntlar paroli kiritgan qiymatingizga yangilandi."
fi
echo " Google kalitlari / SMTP:  sudo nano $ENV_FILE  &&  sudo systemctl restart it-helpdesk"
echo " Tekshirish:  https://$API_DOMAIN/api/health  -> {\"ok\":true}"
echo "------------------------------------------------------------------"
