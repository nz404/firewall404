<h1 align="center">Firewall 404</h1>

<p align="center">
  Panel web untuk mengelola NAT dan filter firewall IPv4 serta IPv6 di Linux.
</p>

<p align="center">
  <strong>Node.js 24+</strong> &nbsp;·&nbsp; SQLite &nbsp;·&nbsp; nftables &nbsp;·&nbsp; iptables-nft
</p>

<p align="center">
  <a href="#pratinjau">Pratinjau</a> &nbsp;·&nbsp;
  <a href="docs/deployment.md">Panduan deploy</a> &nbsp;·&nbsp;
  <a href="docs/deployment.md#backup-dan-upgrade">Backup dan upgrade</a> &nbsp;·&nbsp;
  <a href="docs/deployment.md#pemecahan-masalah">Pemecahan masalah</a> &nbsp;·&nbsp;
  <a href="LICENSE">Lisensi MIT</a>
</p>

## Pratinjau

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

## Fitur

| Area | Kemampuan |
| --- | --- |
| NAT | DNAT, SNAT, MASQUERADE dan redirect untuk IPv4, IPv6 atau keduanya |
| Firewall | Filter INPUT dan FORWARD, prioritas, alias, jadwal, batas laju dan koneksi |
| [Rule Linux](docs/deployment.md#rule-linux) | Urutan dan counter per chain, edit rule sederhana iptables-nft yang sedang berjalan, rollback 60 detik |
| Pemantauan | Peringatan konflik port, penghitung paket dan byte, log per rule dan audit |
| Akses | Peran admin dan viewer, 2FA TOTP, kode pemulihan dan pengelolaan sesi |
| Pemulihan | Pratinjau perintah, backup JSON, undo dan rollback otomatis setelah 60 detik |

Web berjalan sebagai pengguna biasa. Operasi firewall dilakukan oleh helper root yang memvalidasi permintaan JSON. Frontend menggunakan HTML, CSS dan JavaScript tanpa proses build.

## Mulai di Linux

Ikuti [panduan instalasi Debian 13](docs/deployment.md) untuk menyiapkan Node.js di `/usr/bin/node`, npm, systemd dan utilitas firewall. Untuk [upgrade instalasi lama](docs/deployment.md#backup-dan-upgrade), lakukan backup terlebih dahulu.

Dari direktori utama repositori, pasang dependensi dan jalankan tes sebagai pengguna biasa.

```bash
npm install --omit=dev --ignore-scripts --package-lock=false
npm test
```

Setelah prasyarat dan tes berhasil, jalankan installer di server tujuan.

```bash
sudo bash install.sh
sudo systemctl is-active firewall404-fw firewall404-watch firewall404
```

Pada instalasi baru, buat password untuk akun `admin` saat diminta. Panel mendengarkan di `127.0.0.1:8080`. Gunakan [tunnel SSH atau Nginx dengan HTTPS](docs/deployment.md#4-pilih-cara-mengakses-panel) untuk mengaksesnya.

> [!IMPORTANT]
> Siapkan akses console dan pertahankan sesi SSH pertama. Setelah menerapkan perubahan jaringan, uji sesi SSH baru dan akses panel sebelum memilih **Pertahankan** dalam 60 detik.

## Struktur repositori

| Lokasi | Isi |
| --- | --- |
| [`src/web/`](src/web/) | Server HTTP, akun, aturan, akses SQLite dan skema database |
| [`src/web/public/`](src/web/public/) | Antarmuka web, tema dan terjemahan |
| [`src/firewall/`](src/firewall/) | Helper root dan pembuat rule nftables serta iptables-nft |
| [`deploy/`](deploy/) | Unit systemd dan konfigurasi sudoers |
| [`test/`](test/) | Tes Node.js, simulasi helper dan uji integrasi Linux |
| [`docs/`](docs/) | Panduan instalasi, konfigurasi dan pemulihan |
| [`install.sh`](install.sh) | Installer Linux |

Layanan systemd bernama `firewall404`, `firewall404-fw` dan `firewall404-watch`. [Migrasi dari layanan lama](docs/deployment.md#backup-dan-upgrade) mempertahankan akun Linux, konfigurasi dan data di lokasi semula.

## Pengujian

`npm test` memakai SQLite dalam memori dan simulasi firewall. Untuk menguji paket IPv4 dan IPv6 pada kernel Linux, jalankan skrip berikut **hanya di VM percobaan** dengan kedua backend tersedia.

```bash
sudo bash test/linux-vm.sh
```

Skrip memeriksa NAT, filter, akses port manajemen dan rollback. Tunggu hingga muncul `OK nft` dan `OK iptables`.

## Lisensi

[MIT](LICENSE) © 2026 Nz404.
