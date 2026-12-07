#!/bin/sh
# Kunlik SQLite zaxira nusxasi (setup.sh /etc/cron.daily/ ga o'rnatadi). 14 kunlik nusxa saqlanadi.
set -eu
DB=/var/lib/it-helpdesk/helpdesk.db
DIR=/var/backups/it-helpdesk
[ -f "$DB" ] || exit 0
mkdir -p "$DIR"
sqlite3 "$DB" ".backup '$DIR/helpdesk-$(date +%F).db'"
chmod 600 "$DIR"/helpdesk-*.db
find "$DIR" -name 'helpdesk-*.db' -mtime +14 -delete
