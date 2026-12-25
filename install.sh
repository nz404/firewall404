#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Jalankan dengan sudo"; exit 1; }
/usr/bin/node -e 'process.exit(+process.versions.node.split(".")[0]>=24?0:1)' || { echo "Butuh Node.js 24+"; exit 1; }
for binary in /usr/bin/flock /usr/bin/sudo; do
  [ -x "$binary" ] || { echo "$binary diperlukan"; exit 1; }
done
command -v ss >/dev/null || { echo "ss diperlukan untuk mendeteksi listener"; exit 1; }
command -v nft >/dev/null || { echo "nft diperlukan untuk transaksi atomik"; exit 1; }

# Hanya migrasikan unit bawaan. Jangan menimpa unit asing atau mengabaikan drop-in admin.
unit_dir=/etc/systemd/system
units=(firewall404-fw.service firewall404-watch.service firewall404.service)
legacy=()
for unit in "${units[@]}"; do
  old=${unit/firewall404/natpanel}
  for name in "$unit" "$old"; do
    file=$unit_dir/$name
    if [[ ! -e $file && ! -L $file ]]; then
      if systemctl is-active --quiet "$name" || systemctl is-enabled --quiet "$name"; then
        echo "Periksa lokasi unit $name sebelum memasang Firewall 404." >&2
        exit 1
      fi
      continue
    fi
    if [[ -L $file || ! -f $file ]] || ! grep -Fxq "$(grep '^ExecStart=' "deploy/$unit")" "$file"; then
      echo "Unit $file tidak dikenali. Periksa konfigurasi systemd." >&2
      exit 1
    fi
    if [[ $name == "$old" ]]; then
      overrides=$(systemctl show --property=DropInPaths --value "$old")
      if [[ -n $overrides ]] || ! cmp -s "$file" <(sed 's/firewall404/natpanel/g' "deploy/$unit"); then
        echo "Unit $old sudah dikustomisasi. Migrasikan perubahan admin sebelum melanjutkan." >&2
        exit 1
      fi
      legacy+=("$old")
    fi
  done
done

# Jangan menghentikan watchdog selama masih ada perubahan yang perlu dikonfirmasi.
if [[ -f /var/lib/natpanel-fw/rules.json ]]; then
  /usr/bin/node -e '
    const fs = require("node:fs");
    const state = JSON.parse(fs.readFileSync("/var/lib/natpanel-fw/rules.json", "utf8"));
    if (state.previous) {
      console.error("Selesaikan konfirmasi atau pemulihan firewall sebelum upgrade.");
      process.exit(1);
    }
  '
fi
visudo -cf deploy/sudoers

id natpanel &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin natpanel
install -d /opt/natpanel
# Pertahankan identitas sistem natpanel agar upgrade memakai database dan konfigurasi lama.
install -m 644 package.json LICENSE /opt/natpanel/
install -m 644 src/web/server.js src/web/accounts.js src/web/rules.js \
  src/web/database.js src/web/schema.sql /opt/natpanel/
cp -r src/web/public /opt/natpanel/
(cd /opt/natpanel && npm install --omit=dev --ignore-scripts)
chmod -R u=rwX,go=rX /opt/natpanel
install -o root -g root -m 644 src/firewall/natpanel-rules.js src/firewall/natpanel-live.js /usr/local/sbin/
install -o root -g root -m 755 src/firewall/natpanel-fw /usr/local/sbin/natpanel-fw
install -m 440 deploy/sudoers /etc/sudoers.d/natpanel
[ -f /etc/natpanel.env ] || printf 'HOST=127.0.0.1\nPORT=8080\nTRUSTED_PROXY=127.0.0.1\nCOOKIE_SECURE=1\n' > /etc/natpanel.env
install -d -o natpanel -g natpanel -m 700 /var/lib/natpanel
USERS=$(runuser -u natpanel -- /usr/bin/node /opt/natpanel/server.js has-users)
if [ "$USERS" = 0 ]; then
  read -rsp "Password admin (min. 12 karakter): " PW; echo
  printf '%s' "$PW" | runuser -u natpanel -- /usr/bin/node /opt/natpanel/server.js passwd admin
  unset PW
fi

# Pasang hanya tiga unit resmi, termasuk jika direktori sumber masih berisi unit lama.
for unit in "${units[@]}"; do
  install -m 644 "deploy/$unit" "$unit_dir/$unit"
done
systemctl daemon-reload

restore_legacy() {
  local rc=$? old
  trap - EXIT
  set +e
  echo "Migrasi gagal. Mencoba memulai kembali layanan lama dari $backup." >&2
  systemctl disable --now "${units[@]}"
  for old in "${legacy[@]}"; do
    if [[ -f $backup/$old ]]; then
      mv "$backup/$old" "$unit_dir/$old"
    fi
  done
  systemctl daemon-reload
  systemctl enable --now "${legacy[@]}"
  exit "$rc"
}

if (( ${#legacy[@]} )); then
  backup=$(mktemp -d /root/firewall404-units.XXXXXX)
  trap restore_legacy EXIT
  systemctl disable --now "${legacy[@]}"
  for old in "${legacy[@]}"; do
    mv "$unit_dir/$old" "$backup/$old"
  done
  systemctl daemon-reload
  echo "Unit systemd lama disimpan di $backup"
fi

systemctl enable "${units[@]}"
systemctl restart "${units[@]}"
for unit in "${units[@]}"; do
  systemctl is-active --quiet "$unit"
done
trap - EXIT
echo "Instalasi Firewall 404 selesai."
