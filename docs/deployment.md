[← Firewall 404](../README.md)

# Panduan deployment

Jalankan perintah dari direktori utama repositori yang berisi `install.sh` dan `package.json`, kecuali jika disebutkan lain.

Panduan ini memakai **Debian 13 dengan systemd**. Ketiga layanan systemd memakai awalan `firewall404`. Akun Linux `natpanel`, helper, lokasi aplikasi dan data tetap sama agar instalasi lama kompatibel.

**Instalasi baru** dapat mengikuti langkah 1–5. Untuk instalasi lama, mulai dari [Backup dan upgrade](#backup-dan-upgrade).

> **Sebelum mengubah firewall**, siapkan akses console VM atau penyedia VPS dan biarkan sesi SSH pertama tetap terbuka. Uji akses dari sesi kedua. Rollback Firewall 404 hanya mencakup perubahan jaringan yang diterapkan melalui panel.

## 1. Siapkan server

Gunakan akun dengan akses `sudo`. Salin seluruh proyek ke direktori kerja tepercaya, misalnya `~/firewall-404`, di luar `/opt/natpanel`. Pertahankan struktur folder `src/`, `deploy/` dan `test/` saat menyalin. Pastikan file tersembunyi atau tambahan dari sumber yang tidak tepercaya tidak ikut disalin. Installer dijalankan sebagai root.

```bash
cd ~/firewall-404
sudo apt update
sudo apt install -y ca-certificates curl xz-utils gpgv sudo util-linux iproute2 nftables iptables
sudo ss -lntp
sudo nft list ruleset
```

Periksa apakah port TCP 8080 sudah dipakai dan catat port SSH. Jika Docker, UFW atau firewalld aktif, uji dulu pada salinan server. Hindari mengganti backend sistem, mengaktifkan layanan pemuat ruleset lain atau menjalankan `flush ruleset` sebagai bagian dari instalasi.

### Node.js 24 atau lebih baru

Installer, systemd dan helper menjalankan **`/usr/bin/node`**. npm juga harus tersedia saat dipanggil melalui `sudo`. Instalasi Node.js di direktori pribadi lewat nvm saja belum memenuhi kedua syarat ini.

Jika Node.js sudah tersedia, langsung jalankan [pemeriksaan prasyarat](#pemeriksaan-prasyarat). Jika versi lama dikelola paket sistem, gunakan prosedur upgrade paket di server tersebut.

<details>
<summary>Pasang Node.js 24 dari arsip resmi pada Debian baru tanpa Node.js dan npm</summary>

Contoh Bash ini mendukung x86-64 dan ARM64. Skrip mengambil [rilis 24.x](https://nodejs.org/dist/latest-v24.x/), memeriksa [tanda tangan dan checksum Node.js](https://github.com/nodejs/node#verifying-binaries), lalu memasang versi tersebut di `/opt`. Pemasangan manual ini memerlukan pembaruan manual.

```bash
(
  set -euo pipefail
  if command -v node || command -v npm || test -e /usr/bin/node; then
    echo "Periksa instalasi Node.js yang sudah ada."
    exit 1
  fi
  case "$(uname -m)" in
    x86_64) arch=x64 ;;
    aarch64) arch=arm64 ;;
    *) echo "Arsitektur tidak didukung contoh ini"; exit 1 ;;
  esac
  work=$(mktemp -d)
  cd "$work"
  base=https://nodejs.org/dist/latest-v24.x
  curl -fsSL https://github.com/nodejs/release-keys/raw/HEAD/gpg/pubring.kbx -o nodejs.kbx
  curl -fsSL "$base/SHASUMS256.txt.asc" -o sums.asc
  gpgv --keyring "$work/nodejs.kbx" --output sums.txt < sums.asc
  archive=$(awk -v arch="$arch" '$2 ~ ("^node-v24[.][0-9]+[.][0-9]+-linux-" arch "[.]tar[.]xz$") {print $2}' sums.txt)
  test -n "$archive"
  curl -fsSL "$base/$archive" -o "$archive"
  sha256sum --check --ignore-missing sums.txt
  dest="/opt/${archive%.tar.xz}"
  sudo install -d /opt /usr/local/bin
  sudo mkdir "$dest"
  sudo tar -xJf "$archive" --strip-components=1 --no-same-owner -C "$dest"
  sudo ln -s "$dest/bin/node" /usr/bin/node
  sudo ln -s "$dest/bin/npm" /usr/local/bin/npm
  printf 'Arsip terverifikasi tersimpan di %s\n' "$work"
)
```

</details>

### Pemeriksaan prasyarat

```bash
/usr/bin/node -e 'require("node:sqlite"); console.log(process.version); process.exitCode = Number(process.versions.node.split(".")[0]) < 24 ? 1 : 0'
npm --version
sudo npm --version
sudo nft --version
for tool in iptables ip6tables iptables-restore ip6tables-restore iptables-save ip6tables-save; do
  sudo "$tool" --version
done
```

Lanjutkan jika Node.js minimal 24 dan semua perintah berhasil. Untuk backend iptables, gunakan varian `(nf_tables)` pada kedua keluarga IP. Mode legacy ditolak. Helper memakai `nft` juga saat backend iptables dipilih agar perpindahan antar-chain dilakukan dalam satu transaksi.

## 2. Uji dan pasang

Dari direktori sumber, jalankan pemeriksaan berikut sebagai pengguna biasa. `npm test` memakai SQLite dalam memori dan simulasi firewall.

```bash
bash -n install.sh
bash -n test/linux-vm.sh
sudo visudo -cf deploy/sudoers
npm install --omit=dev --ignore-scripts --package-lock=false
npm test
```

**Khusus VM percobaan**, jalankan juga uji kernel berikut. Skrip membuat namespace jaringan dan mount sementara, menguji paket IPv4/IPv6 serta menunggu 62 detik untuk setiap uji timeout, termasuk satu uji tambahan iptables-nft. Hasil yang diharapkan adalah `OK nft` dan `OK iptables`.

```bash
sudo bash test/linux-vm.sh
```

Setelah pemeriksaan berhasil, jalankan installer dari terminal interaktif. Server memerlukan akses ke registry npm atau cache yang sudah lengkap.

```bash
sudo bash install.sh
```

Saat database belum memiliki pengguna, installer meminta password untuk akun **`admin`**. Gunakan minimal 12 karakter dan maksimal 72 byte. Tidak ada password bawaan. Installer menyalin aplikasi ke `/opt/natpanel`, memasang dependensi, memeriksa sudoers, lalu mengaktifkan dan memulai tiga layanan.

| Unit systemd | Fungsi |
| --- | --- |
| `firewall404.service` | Menjalankan web sebagai pengguna biasa `natpanel` |
| `firewall404-fw.service` | Memulihkan firewall saat boot. Status `active (exited)` normal untuk unit ini |
| `firewall404-watch.service` | Menjalankan helper untuk memantau tenggat rollback dan jadwal rule |

Web hanya memiliki akses sudo ke perintah helper yang tercantum di [deploy/sudoers](../deploy/sudoers). Pertahankan kepemilikan root pada helper dan file konfigurasi sistem.

## 3. Verifikasi instalasi

```bash
sudo systemctl is-active firewall404-fw firewall404-watch firewall404
sudo systemctl is-enabled firewall404-fw firewall404-watch firewall404
sudo -u natpanel sudo -n /usr/local/sbin/natpanel-fw status
curl -fsS http://127.0.0.1:8080/ | grep -F '<title>Firewall 404</title>'
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/me
```

Harapkan tiga status `active`, tiga status `enabled`, JSON dari helper, judul halaman, lalu HTTP **401** karena permintaan terakhir belum login. Pada instalasi baru, periksa `pending: false` dan daftar `protectedPorts`. Sesuaikan port pada perintah jika Anda mengganti `PORT`.

## 4. Pilih cara mengakses panel

Installer membuat `/etc/natpanel.env` jika belum ada. Konfigurasi awal membatasi HTTP ke loopback.

```ini
HOST=127.0.0.1
PORT=8080
TRUSTED_PROXY=127.0.0.1
COOKIE_SECURE=1
```

Gunakan `sudoedit /etc/natpanel.env` untuk mengubahnya. Pertahankan `HOST=127.0.0.1` dan `COOKIE_SECURE=1`. Jangan membuka port 8080 ke internet.

### Opsi A — Tunnel SSH untuk akses pribadi

Bila hanya memakai SSH, kosongkan nilai `TRUSTED_PROXY=` agar aplikasi mengabaikan header proxy dari klien. Restart web dengan `sudo systemctl restart firewall404`. Jalankan perintah berikut **di komputer Anda** dan ganti pengguna serta host SSH.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:8080 pengguna@server.example.com
```

Biarkan terminal terbuka dan buka [http://localhost:18080](http://localhost:18080). Gunakan nama `localhost` untuk [pengecualian cookie Secure](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#secure). Jika browser menolak cookie, gunakan opsi HTTPS. Untuk SSH nonstandar tambahkan `-p 2222` sebelum alamat server dan sesuaikan nomornya. Lihat [panduan port forwarding OpenSSH](https://man.openbsd.org/ssh#L).

### Opsi B — Nginx dengan HTTPS

Contoh ini memakai satu Nginx di mesin yang sama. Siapkan DNS, Nginx, dan sertifikat TLS yang valid untuk domain Anda. Gunakan `TRUSTED_PROXY=127.0.0.1`. Tambahkan baris berikut di `/etc/natpanel.env` **sebelum menerapkan filter** jika panel diakses lewat TCP 443.

```ini
PROTECTED_PORTS=443
```

Jika perlu, masukkan port lain dalam satu baris, misalnya `PROTECTED_PORTS=443,2222`. Firewall 404 mengecualikan port TCP terlindungi dari pemblokiran INPUT serta DNAT/redirect miliknya. **Port 443 yang dilindungi juga tidak bisa diteruskan oleh DNAT Firewall 404.** Pilih port manajemen lain bila 443 dipakai layanan NAT.

Buat `/etc/nginx/conf.d/firewall-404.conf` dengan `sudoedit`. Ganti domain, kedua jalur sertifikat dan **alamat IP admin**. Alamat `192.0.2.10` hanya contoh. Gunakan alamat sumber yang benar-benar terlihat oleh Nginx atau subnet VPN admin.

```nginx
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name panel.example.com;

    ssl_certificate     /etc/letsencrypt/live/panel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/panel.example.com/privkey.pem;

    allow 192.0.2.10;
    deny all;

    client_max_body_size 32m;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 130s;
    }
}
```

Hilangkan baris `listen [::]:443 ssl;` bila IPv6 dinonaktifkan. Jika akses admin melalui IPv6, tambahkan alamat IPv6 admin dengan `allow` sebelum `deny all`. Contoh ini menimpa header IP klien untuk satu proxy tepercaya. Sesuaikan konfigurasi bila ada CDN atau proxy tambahan. Lihat dokumentasi Nginx tentang [TLS](https://nginx.org/en/docs/http/configuring_https_servers.html), [proxy](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) dan [pembatasan IP](https://nginx.org/en/docs/http/ngx_http_access_module.html).

```bash
sudo systemctl restart firewall404
sudo nginx -t && sudo systemctl reload nginx
sudo -u natpanel sudo -n /usr/local/sbin/natpanel-fw status
```

Jika Nginx belum aktif, jalankan `sudo systemctl enable --now nginx` setelah `nginx -t` berhasil. Buka `https://panel.example.com` dari jaringan admin. Pastikan firewall eksternal dan security group mengizinkan akses dari jaringan tersebut.

## 5. Login dan uji perubahan pertama

1. Login sebagai `admin`. Buka **Pengaturan → Keamanan → Buat QR**, aktifkan 2FA, lalu simpan recovery code di tempat aman. Pastikan waktu server dan perangkat autentikator sinkron.
2. Periksa **Pengaturan → Jaringan** dan daftar port terlindungi. Helper selalu menyertakan TCP 22 dan 8080, membaca `PORT` dan `PROTECTED_PORTS`, serta mencoba mendeteksi port SSH. Setelah mengubah port, restart web dan terapkan ulang konfigurasi melalui panel agar rule aktif ikut diperbarui.
3. Aktifkan forwarding sesuai kebutuhan jika server meneruskan paket antarmuka. Untuk IPv6, helper menetapkan `accept_ra=2` pada antarmuka yang menerima Router Advertisement sebelum mengaktifkan forwarding. Periksa kembali rute default.
4. Pilih **Tambah rule → Lihat perintah**. Tinjau konflik, alamat sumber, interface dan port. Pilih **Terapkan** lalu masukkan password.
5. Dalam **60 detik**, buat koneksi SSH baru dan buka kembali panel. Pilih **Pertahankan** jika keduanya berfungsi. Pilih **Batalkan sekarang** atau biarkan tenggat berakhir jika akses terganggu. Watchdog dapat mengembalikan firewall saat web berhenti. Web menyinkronkan SQLite saat aktif kembali.

```bash
sysctl net.ipv4.ip_forward
sysctl net.ipv6.conf.all.forwarding
ip -6 route show default
sudo nft list ruleset
```

## Rule Linux

Masuk sebagai admin dan buka **Rule Linux → Muat ulang** untuk membaca snapshot kernel. **Firewall** tetap digunakan untuk mengelola konfigurasi panel yang persisten. Sebelum upgrade, pasang versi lengkap melalui installer agar helper, modul `natpanel-live.js`, sudoers dan UI sesuai.

- Pilih keluarga IP, tabel dan chain dari daftar. Nomor dimulai dari 1 pada setiap chain dan tetap sama saat pencarian. Nomor menunjukkan urutan lokal. Jump dapat meneruskan pemrosesan ke chain lain. Untuk base chain, lihat juga hook, priority dan policy.
- `nf_tables` mencakup nftables dan iptables-nft. Jika kernel memuat tabel legacy dan utilitas terkait tersedia, panel juga menampilkan snapshot `iptables-legacy-save` dan `ip6tables-legacy-save` dalam mode hanya baca.
- **Ubah** tersedia untuk rule tanpa komentar di chain bawaan IPv4/IPv6 dengan satu port tujuan TCP/UDP, penghitung dan match sederhana yang dikenali. Pada `filter/INPUT` dan `filter/FORWARD` Anda bisa mengganti port serta ACCEPT/DROP. Pada `nat/PREROUTING` Anda bisa mengganti port masuk dan nilai tujuan DNAT/REDIRECT yang sudah ada. Alamat sumber, interface, protokol dan posisi tetap.
- Chain khusus, jump, rule panel, port manajemen, ekstensi xt yang tidak bisa diurai serta bentuk lain hanya bisa dilihat. Kernel tidak selalu mencatat pemilik rule. Hindari mengedit rule yang dikelola layanan lain, termasuk rule tanpa komentar. Hindari perubahan paralel dari terminal maupun otomasi.
- Perubahan hanya berlaku pada konfigurasi yang sedang berjalan. Tombol **Urungkan**, backup JSON dan pemulihan saat boot pada tab Firewall berlaku untuk rule panel. Jika ingin menyimpan perubahan manual setelah reboot, perbarui konfigurasi asal setelah pengujian.

### Uji edit dan rollback

Jalankan di VM percobaan setelah pemasangan. Siapkan console dan biarkan sesi SSH lama terbuka. Bandingkan panel dengan hasil berikut.

```bash
sudo systemctl is-active firewall404-watch
sudo -u natpanel sudo -n /usr/local/sbin/natpanel-fw live
sudo iptables -t filter -L INPUT -n -v --line-numbers
sudo ip6tables -t filter -L INPUT -n -v --line-numbers
sudo nft -a -n list ruleset
```

1. Pastikan port SSH, panel dan reverse proxy tercantum di port terlindungi. Tambahkan port manajemen tambahan ke `PROTECTED_PORTS` di `/etc/natpanel.env` bila perlu.
2. Pilih rule uji yang aman, klik **Ubah → Tinjau perubahan**, periksa nilai lama dan baru lalu masukkan password. Helper menguji operasi nft dan memeriksa ulang urutan chain serta isi rule sebelum mengganti satu handle. Jika snapshot kedaluwarsa, muat ulang daftar.
3. Tutup tab tanpa konfirmasi. Setelah sekitar 60 detik, periksa kembali dengan perintah di atas. Watchdog berjalan di server meskipun browser terputus. Buka ulang panel dan periksa audit. Uji otomatis di `test/linux-vm.sh` juga memeriksa pengembalian urutan rule manual.
4. Untuk mempertahankan perubahan, uji koneksi SSH baru dan buka panel di tab baru, lalu klik **Pertahankan** dari sesi yang menerapkan rule sebelum tenggat. Konfirmasi mengakhiri perlindungan rollback. Selama menunggu, **Batalkan sekarang** memulihkan perubahan lebih awal.

Jika pihak lain mengubah atau menghapus rule yang sama saat menunggu, helper menolak menimpa konfigurasi yang tidak dikenali. Gunakan console untuk memeriksa `sudo journalctl -u firewall404-watch -n 80`, snapshot kernel dan jurnal root `/var/lib/natpanel-fw/rules.json`. Pulihkan rule sasaran ke kondisi awal pada handle yang sama bila memungkinkan. Jangan hapus jurnal atau melakukan flush.

## Backup dan upgrade

### Migrasi layanan systemd

| Sebelumnya | Sekarang | Peran |
| --- | --- | --- |
| `natpanel.service` | `firewall404.service` | Web |
| `natpanel-watch.service` | `firewall404-watch.service` | Watchdog dan jadwal |
| `natpanel-fw.service` | `firewall404-fw.service` | Pemulihan saat boot |

Pakai installer versi baru dari direktori sumber lengkap. Menyalin `public/` saja hanya memperbarui tampilan. Installer menghentikan dan menonaktifkan unit lama, mengarsipkannya di direktori unik `/root/firewall404-units.*`, lalu mengaktifkan ketiga unit baru. Akses web akan terputus sementara. Jika aktivasi gagal selama migrasi, installer mencoba mengaktifkan kembali layanan lama. Proses ini hanya memulihkan unit systemd.

Installer mempertahankan `/etc/natpanel.env` termasuk nilai `HOST`, `PORT` dan `COOKIE_SECURE`. Akun Linux, lokasi SQLite, nama helper, aturan sudoers dan penanda kepemilikan firewall tetap memakai `natpanel`. Perbarui skrip monitoring dan perintah administrasi yang merujuk ke unit lama.

Jika ada unit lama yang dimodifikasi atau memakai drop-in, simpan hasil `sudo systemctl cat natpanel.service natpanel-fw.service natpanel-watch.service` secara aman. Pindahkan penyesuaian ke drop-in untuk unit baru, lalu kembalikan unit lama ke versi bawaan sebelum menjalankan installer. Periksa dependensi antarlayanan setelah penyesuaian.

### Pencadangan dan pemasangan

**Unduh backup** menghasilkan JSON berisi rule dan alias. **Pulihkan backup** mengganti daftar tersebut dan memerlukan konfirmasi jaringan. Akun, rahasia 2FA, sesi, pengaturan dan audit tersimpan di SQLite.

Untuk upgrade, selesaikan transaksi yang tertunda, unduh JSON dan ambil snapshot VM. Gunakan direktori sumber versi baru di luar `/opt/natpanel`. Jalankan tes pada langkah 2 sebelum menghentikan web. Perintah berikut menggunakan lokasi data standar dan membuat salinan yang hanya dapat diakses root.

```bash
sudo -u natpanel sudo -n /usr/local/sbin/natpanel-fw status
```

Lanjutkan hanya jika `pending` bernilai `false`. Pilih waktu tanpa perubahan jadwal selama pencadangan.

```bash
(
  set -e
  backup=$(sudo mktemp -d /root/firewall-404-backup.XXXXXX)
  echo "$backup"
  web=firewall404.service
  if sudo test -f /etc/systemd/system/natpanel.service; then
    web=natpanel.service
  fi
  sudo systemctl stop "$web"
  sudo cp -a /var/lib/natpanel /var/lib/natpanel-fw /etc/natpanel.env "$backup/"
  if sudo test -f /etc/sysctl.d/99-natpanel.conf; then
    sudo cp -a /etc/sysctl.d/99-natpanel.conf "$backup/"
  fi
  sudo bash install.sh
)
```

Installer menjalankan migrasi SQLite otomatis. Ulangi langkah 3 serta uji login dan akses SSH. Pastikan semua unit baru aktif dan tidak ada unit lama yang masih berjalan.

```bash
sudo systemctl is-active firewall404-fw firewall404-watch firewall404
sudo systemctl list-units --state=running 'natpanel*.service'
```

Jika installer berhenti sebelum migrasi dimulai, periksa pesan kesalahan dan hidupkan kembali unit web yang tadi dihentikan. Jika upgrade gagal, periksa jurnal sebelum melanjutkan. Untuk mengembalikan seluruh sistem ke versi lama, pulihkan snapshot yang mencakup aplikasi, database, state helper dan konfigurasi sistem pada waktu yang sama. Hindari memulihkan database saja karena revisi firewall dapat berbeda.

## Pemecahan masalah

```bash
sudo journalctl -u firewall404 -u firewall404-fw -u firewall404-watch -b -n 100 --no-pager
sudo visudo -cf /etc/sudoers.d/natpanel
sudo -u natpanel sudo -n /usr/local/sbin/natpanel-fw status
sudo ss -lntp
```

| Gejala | Pemeriksaan |
| --- | --- |
| Installer gagal menemukan Node.js | Periksa `/usr/bin/node --version`, `sudo npm --version` dan dukungan `node:sqlite`. |
| Nginx mengembalikan 502 | Uji HTTP loopback di langkah 3. Cocokkan `PORT` dengan `proxy_pass`. |
| Nginx mengembalikan 403 | Periksa alamat IP yang dilihat Nginx dan daftar `allow`. |
| Login berulang | Periksa HTTPS, cookie Secure, waktu perangkat dan apakah sesi sudah kedaluwarsa. |
| Apply ditolak atau rollback tertunda | Periksa status watchdog, sudoers dan jurnal. Jangan menghapus `/var/lib/natpanel-fw/rules.json` atau menjalankan flush. |
| Backend iptables ditolak | Pastikan utilitas IPv4 dan IPv6 berasal dari varian `nf_tables`. Tinjau rule yang ada sebelum mengubah backend. |

### Reset password dari console

Gunakan nama akun admin yang sudah ada. Contoh ini memakai database standar, mencabut semua sesi akun tersebut dan mempertahankan 2FA. Nama baru akan membuat akun admin baru.

```bash
sudo -v
read -rsp 'Password admin baru: ' pw
printf '\n'
printf '%s' "$pw" | sudo -n -u natpanel /usr/bin/node /opt/natpanel/server.js passwd admin
unset pw
```

## Lisensi

[MIT](../LICENSE) © 2026 Nz404.
