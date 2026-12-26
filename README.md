<h1 align="center">Firewall 404 v2.0.1</h1>

<p align="center">Panel firewall dan NAT IPv4/IPv6 untuk Linux</p>
<p align="center"><strong>Go 1.26+</strong> &nbsp;·&nbsp; SQLite &nbsp;·&nbsp; systemd &nbsp;·&nbsp; MIT</p>

## Firewall dan NAT untuk Linux

Firewall 404 mengelola firewall dan NAT IPv4/IPv6 di server Linux. Panel web berjalan sebagai akun sistem `firewall404`. Daemon `firewall404d` memeriksa identitas klien di Unix socket dan memvalidasi setiap perubahan. Aset web sudah tertanam di binary Go.

[Instalasi](#instalasi) · [Pratinjau](#pratinjau) · [Panduan deploy](docs/deploy.md) · [Rilis terbaru](https://github.com/nz404/firewall404/releases/latest)

## Fitur

- DNAT, SNAT, MASQUERADE dan redirect, dengan backend nftables dan kompatibilitas iptables-nft.
- Filter INPUT dan FORWARD, prioritas, alias IP/port, jadwal, pembatasan koneksi, logging dan hit counter.
- Urutan rule kernel, preview dan peringatan konflik port. Editor rule Linux terbatas pada ekspresi yang dikenali. Lihat [batas editor](docs/rules.md).
- Admin dan viewer, TOTP, recovery code, CSRF, pembatasan login, manajemen sesi dan audit.
- Backup, restore, undo dan rollback otomatis untuk perubahan firewall yang belum dikonfirmasi dalam 60 detik.

## Syarat

Gunakan Linux dengan systemd, APT (Debian/Ubuntu) atau DNF (RHEL dan turunannya), CPU x86-64 atau ARM64, serta dukungan kernel nf_tables. Diperlukan Bash, coreutils, awk, akses administratif dan terminal interaktif. Instalasi dari GitHub memerlukan akses HTTPS ke GitHub Releases dan repositori paket sistem. Go hanya dibutuhkan untuk build dari source. Untuk migrasi xtables lama, periksa utilitas `iptables-nft-save` dan `ip6tables-nft-save`. RPM menjadikan `iptables-nft` opsional karena [Red Hat menandai paket itu sebagai deprecated](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.0_release_notes/deprecated_functionality).

**Sebelum mulai**, siapkan console cadangan dan pertahankan sesi SSH saat ini. Port TCP 22 dan 8080 dilindungi dalam rule panel. Untuk SSH nonstandar, gunakan `--ssh-port` saat instalasi pertama, terutama untuk SSH socket activation. Kebijakan firewall lain tetap berlaku. Installer tidak menjalankan flush, mengaktifkan forwarding atau mengubah konfigurasi SSH.

> Jika server masih memakai versi Node.js, gunakan [panduan migrasi](docs/deploy.md#6-migrasi-dari-node). Pasang paket secara manual dan ikuti bagian migrasi sebelum aktivasi.

## Instalasi

### Git clone dan paket terbaru

Persiapkan alat unduh sesuai distro. Pada Debian atau Ubuntu jalankan `sudo apt-get update` dan `sudo apt-get install git curl ca-certificates`. Pada RHEL gunakan `sudo dnf install git curl ca-certificates`.

```bash
git clone https://github.com/nz404/firewall404.git
cd firewall404
bash install.sh
```

Installer memilih paket dari [rilis stabil terbaru](https://github.com/nz404/firewall404/releases/latest) melalui [tautan unduhan GitHub](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases), memeriksa SHA256 dan arsitektur, memasang dependensi melalui APT atau DNF, lalu menjalankan aktivasi. Jalankan dari akun dengan sudo atau dari terminal root. Untuk SSH di port 2222, ganti perintah terakhir dengan `bash install.sh --ssh-port 2222`.

### Build dari source

Jika rilis belum tersedia atau ingin memakai checkout lokal, pasang Go 1.26+, Git dan GNU Make. Jalankan sebagai user biasa dengan akses sudo. Build membuat paket lokal terlebih dahulu agar instalasi dan uninstall tetap tercatat di package manager.

```bash
bash install.sh --source
```

### Pasang paket tanpa clone

Unduh `SHA256SUMS` dan satu paket yang cocok ke direktori kosong. Pilih `amd64.deb` atau `x86_64.rpm` untuk x86-64, `arm64.deb` atau `aarch64.rpm` untuk ARM64. Pastikan nama paket yang dipilih tampil dengan hasil `OK`. Jika verifikasi gagal, hentikan instalasi. Checksum dari sumber yang sama hanya memeriksa integritas. Paket belum ditandatangani.

```bash
uname -m
sha256sum --ignore-missing --strict -c SHA256SUMS
```

Debian dan Ubuntu

```bash
sudo apt-get update
sudo apt-get --no-remove install ./firewall404_*_*.deb
```

RHEL dengan DNF

```bash
rpm -K ./firewall404-*.rpm
sudo dnf install ./firewall404-*.rpm
```

Untuk instalasi manual **server baru**, jalankan `sudo /usr/sbin/firewall404-activate`. Hook paket menyiapkan akun, izin dan unit. Aktivasi terpisah memberi waktu untuk memeriksa port SSH sebelum layanan mulai.

## Admin pertama dan akses panel

Aktivasi meminta password akun `admin` dua kali tanpa echo. Gunakan minimal 12 karakter dan maksimal 72 byte. Tidak ada password bawaan. Password dikirim melalui stdin. Setelah masuk, aktifkan TOTP dan simpan recovery code di tempat aman.

```bash
sudo systemctl is-active firewall404d firewall404
sudo runuser -u firewall404 -- /usr/bin/firewall404ctl status
curl -I http://127.0.0.1:8080/
```

Periksa versi di **Pengaturan → Akun saya** atau jalankan `/usr/bin/firewall404 --version`.

Harapkan dua status `active` dan HTTP 200. Periksa `protectedPorts`, lalu uji sesi SSH kedua. Panel bawaan hanya mendengarkan di loopback dengan cookie Secure untuk HTTPS.

Untuk uji melalui tunnel SSH, set `FIREWALL404_COOKIE_SECURE=0` di `/etc/firewall404/firewall404.env`, pertahankan host `127.0.0.1`, lalu jalankan `sudo systemctl restart firewall404`. Dari komputer dengan browser jalankan

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 operator@IP_SERVER
```

Buka `http://127.0.0.1:18080`. Sesuaikan username, IP dan opsi `-p` dengan SSH server. Hindari HTTP langsung di LAN untuk login.

## Reverse proxy HTTPS

Contoh berikut memakai Nginx pada host yang sama dan sertifikat TLS yang sudah tersedia. Edit `/etc/firewall404/firewall404.env` dengan izin 0600 milik root. Gabungkan port 443 dengan port SSH khusus yang sudah ada. Contoh ini memakai SSH 2222.

```ini
FIREWALL404_HOST=127.0.0.1
FIREWALL404_PORT=8080
FIREWALL404_COOKIE_SECURE=1
FIREWALL404_TRUSTED_PROXY=127.0.0.1
FIREWALL404_PROTECTED_PORTS=2222,443
```

Sesuaikan nama domain dan path sertifikat. Proxy menimpa header alamat klien. Konfigurasi ini mengasumsikan hanya satu proxy tepercaya.

```nginx
server {
    listen 443 ssl;
    server_name firewall.example.com;

    ssl_certificate /etc/letsencrypt/live/firewall.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/firewall.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 65s;
    }
}
```

Selesaikan transaksi pending sebelum restart. Jalankan dari console, uji HTTPS dan SSH baru, lalu batasi akses proxy ke jaringan administrasi sesuai kebijakan host.

```bash
sudo nginx -t
sudo systemctl restart firewall404d firewall404
sudo systemctl reload nginx
```

## Upgrade

Buat snapshot dan selesaikan semua perubahan pending. Installer bisa dijalankan kembali pada instalasi Go aktif. Ia mempertahankan database, jurnal, konfigurasi lokal dan kredensial. Restart daemon menerapkan kembali rule yang sudah dikonfirmasi. Periksa port SSH dahulu.

```bash
git pull --ff-only
bash install.sh
```

Untuk paket manual, pasang versi baru dengan package manager, tinjau `.rpmnew` atau `.dpkg-dist` lalu jalankan `sudo /usr/sbin/firewall404-activate`. Jika daemon sebelumnya berhenti, tinjau jurnal dan port dari console lalu gunakan `--resume`. Lihat [backup dan pemulihan](docs/deploy.md#7-upgrade-go-dan-rollback).

## Uninstall

Selesaikan transaksi pending dan cadangkan data sebelum melepas paket.

```bash
sudo bash uninstall.sh
```

Tanpa clone, salin konfigurasi dan gunakan `sudo dpkg --remove firewall404` atau `sudo rpm -e firewall404`. Hook penghapusan menghentikan dan menonaktifkan kedua unit vendor. Akun sistem, database, jurnal dan rule aktif di kernel tetap ada. Setelah paket dilepas, daemon tidak lagi memulihkan rule saat reboot. Tinjau kebijakan firewall host dari console.

## Troubleshooting

| Gejala | Pemeriksaan |
|---|---|
| Unduh gagal atau checksum berbeda | Periksa rilis terbaru dan arsitektur. Unduh ulang kedua file. Gunakan `--source` bila belum ada rilis. |
| Login kembali ke halaman masuk | Periksa HTTPS, cookie Secure, Host proxy dan jam server untuk TOTP. |
| Tidak bisa membuka IP LAN | Host bawaan adalah loopback. Gunakan HTTPS proxy atau tunnel SSH. |
| Service gagal saat mulai | Jalankan `sudo journalctl -b -u firewall404d -u firewall404 -n 100 --no-pager`. Periksa port, systemd, nftables dan audit SELinux. |
| Status data tidak lengkap atau revisi berbeda | Hentikan perubahan dan pulihkan pasangan database serta jurnal dari satu snapshot. Jangan mengulang `-init`. |
| Lupa password | Ikuti [reset lokal](docs/deploy.md#5-pemeriksaan-dan-perawatan). Reset mencabut sesi akun dan mempertahankan 2FA. |

## Build dan rilis

```bash
make test
make tools
make packages ARCH=amd64 NFPM="$PWD/bin/tools/nfpm"
make packages ARCH=arm64 NFPM="$PWD/bin/tools/nfpm"
```

`make tools` memasang nFPM lokal di `bin/tools/`. Hasil paket dan checksum per arsitektur berada di `dist/`. Tag stabil `vMAJOR.MINOR.PATCH` yang menunjuk ke HEAD menentukan versi paket. Build tanpa tag membaca [versi source](internal/identity/VERSION). Tag `v2.0.1` menghasilkan aplikasi `2.0.1` dan paket `2.0.1-1`. Untuk upgrade dari source, checkout tag rilis yang lebih baru. Workflow CI menjalankan `make test` pada push dan pull request. Push tag stabil menjalankan pengujian, membangun empat paket dan menerbitkan `SHA256SUMS` bersama paket melalui [GitHub CLI](https://cli.github.com/manual/gh_release_create).

Sesuai kebijakan proyek, `*_test.go` dan `test/` dikecualikan dari Git. Checkout Git menjalankan kompilasi, vet, pemeriksaan skrip dan uji CLI. Suite unit dan integrasi VM lengkap memerlukan arsip sumber lokal yang menyertakan tes.

[Deploy dan migrasi](docs/deploy.md) · [Rule](docs/rules.md) · [Daemon](docs/daemon.md) · [Web dan auth](docs/web.md) · [Migrasi offline](docs/migration.md)

## Pratinjau

Tangkapan layar antarmuka yang dipertahankan dari versi sebelumnya.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img src="docs/images/dashboard.png" alt="Dashboard Firewall 404 menampilkan status jaringan, port terlindungi, dan rule Web serta WireGuard">
</picture>

<p align="center">
  <a href="docs/images/dashboard.png">Tema terang</a> &nbsp;·&nbsp;
  <a href="docs/images/dashboard-dark.png">Tema gelap</a>
</p>

<details>
<summary><strong>Login dan pengaturan</strong></summary>

| Halaman masuk | Pengaturan akun |
| --- | --- |
| [![Login Firewall 404](docs/images/login.png)](docs/images/login.png) | [![Pilihan bahasa dan tema](docs/images/settings.png)](docs/images/settings.png) |

</details>

<details>
<summary><strong>Tampilan ponsel</strong></summary>

| Login | Dashboard | Pengaturan |
| --- | --- | --- |
| [![Login di ponsel](docs/images/login-mobile.png)](docs/images/login-mobile.png) | [![Daftar rule di ponsel](docs/images/dashboard-mobile.png)](docs/images/dashboard-mobile.png) | [![Pengaturan tema gelap di ponsel](docs/images/settings-mobile.png)](docs/images/settings-mobile.png) |

</details>

## Lisensi

[MIT](LICENSE) © 2026 Nz404.
