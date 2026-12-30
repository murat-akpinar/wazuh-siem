#!/bin/sh
# Off-host copy of the backups of v5/backup.py (4.14: scripts/backup.sh, /var/backups/wazuh), run as root on ANOTHER machine (pull, so a
# compromised manager host cannot delete or overwrite these copies). Each run makes a dated
# copy; unchanged files are hard links to the previous one, so 14 copies cost little space.
#   sh backup-pull.sh murat@192.168.1.130 [/var/backups/wazuh-remote]
# One-time setup:
#   backup host: ssh-keygen -t ed25519 -N '' -C wazuh-backup-pull -f /root/.ssh/wazuh-backup
#                ssh-keyscan <manager> >> /root/.ssh/known_hosts
#   manager host, ~murat/.ssh/authorized_keys (read-only, backup dir only):
#     command="sudo --preserve-env=SSH_ORIGINAL_COMMAND /usr/bin/rrsync -ro /var/backups/wazuh5",restrict ssh-ed25519 AAAA... wazuh-backup-pull
#   cron on the backup host, after the 02:15 backup: 45 2 * * * root sh /usr/local/sbin/backup-pull.sh murat@<manager>
set -eu
SRC=${1:?usage: backup-pull.sh user@manager [dest]} D=${2:-/var/backups/wazuh-remote}
KEEP_DAYS=${KEEP_DAYS:-14} KEY=${SSH_KEY:-/root/.ssh/wazuh-backup}
d=$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$D"; chmod 700 "$D"
rm -rf "$D"/*.part
# no --delete on purpose: what disappears on the manager stays in the older copies here
ld=; [ -d "$D/latest" ] && ld="--link-dest=$D/latest"
rsync -a --exclude="*.part" -e "ssh -i $KEY -o BatchMode=yes" $ld "$SRC:" "$D/$d.part/"
touch "$D/$d.part"   # rsync gave it the date of the source: with a stale source the cleanup below deleted every copy
mv "$D/$d.part" "$D/$d"
ln -sfn "$d" "$D/latest"
# a source that exists but is empty (rebuilt host) must not age the good copies out
ls "$D/$d"/manager-*.tgz >/dev/null 2>&1 || { echo "backup-pull: no manager-*.tgz in $D/$d, old copies kept" >&2; exit 1; }
find "$D" -mindepth 1 -maxdepth 1 -type d -name '20*' -mtime +"$KEEP_DAYS" -exec rm -rf {} +
echo "backup-pull: $D/$d ($(du -sh "$D/$d" | cut -f1), all copies $(du -sh "$D" | cut -f1))"
