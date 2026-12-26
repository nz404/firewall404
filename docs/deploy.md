# Firewall 404 · Panduan deploy Linux

Paket Linux amd64 dan arm64. Uji dahulu di VM dengan akses console dan snapshot yang bisa dipulihkan. Siapkan sesi SSH cadangan. Gunakan console root untuk perintah instalasi. Setelah instalasi, web berjalan sebagai akun sistem `firewall404` dan akses root hanya diperlukan daemon serta operasi administratif lokal. Tidak diperlukan Node.js, sudoers baru, Docker atau build frontend.

## 1. Pilih jalur instalasi

- **Server baru** mengikuti bagian 2, 3, 4 dan 5.
- **Migrasi Node** mengikuti bagian 2, 6, 4 dan 5 secara berurutan. Jangan menginisialisasi database baru.
- **Upgrade versi Go** mengikuti bagian 7. Pertahankan database dan jurnal berpasangan.

Hook paket membuat akun, menyiapkan direktori dan memuat ulang unit. Aktivasi pertama dilakukan oleh installer atau perintah terpisah. Konfigurasi bawaan berada di `/etc/firewall404/firewall404.env`. Unit vendor dipasang di `/usr/lib/systemd/system`. Gunakan `systemctl cat` untuk memeriksa override sebelum mengaktifkan layanan.

## 2. Verifikasi dan instal paket

Unduh satu paket dan `SHA256SUMS` dari [GitHub Releases](https://github.com/nz404/firewall404/releases/latest) ke direktori kosong. Pilih `.deb` untuk Debian/Ubuntu dan `.rpm` untuk RHEL. Nama arsitektur untuk x86-64 adalah `amd64` dan `x86_64`. Untuk ARM64 gunakan `arm64` dan `aarch64`. Verifikasi dari direktori berisi kedua file. Periksa bahwa nama paket yang akan dipasang menghasilkan `OK`. Jika gagal, hentikan proses. Paket belum ditandatangani. Checksum dari saluran unduhan yang sama hanya memeriksa integritas.

```bash
uname -m
sha256sum --ignore-missing --strict -c SHA256SUMS
```

Periksa `getent passwd firewall404`. Akun yang sudah ada harus merupakan akun sistem khusus dengan home `/var/lib/firewall404` atau `/home/firewall404` dan shell nologin atau false. Jangan menggunakan akun login interaktif. Gunakan salah satu jalur instalasi berikut.

**Debian atau Ubuntu**

```bash
apt-get update
apt-get --no-remove install ./firewall404_*_*.deb
```

**RHEL dengan DNF**

```bash
rpm -K ./firewall404-*.rpm
dnf install ./firewall404-*.rpm
```

Setelah paket terpasang, hook menjalankan sysusers dan tmpfiles. Verifikasi hasil sebelum aktivasi.

```bash
id firewall404
stat -c '%U:%G %a %n' /var/lib/firewall404 /var/lib/firewall404d
/usr/sbin/nft --version
```

Harapkan direktori web `firewall404:firewall404 700` dan direktori daemon `root:root 700`. Untuk migrasi rule xtables lama, pastikan `/usr/sbin/iptables-nft-save` dan `/usr/sbin/ip6tables-nft-save` tersedia. Backend iptables memakai nf_tables. Jika SELinux aktif, periksa audit dan label file sesuai kebijakan distro tanpa mematikan SELinux.

## 3. Inisialisasi server baru

Jika `install.sh` berhasil, lanjutkan ke pemeriksaan pada bagian 5. Jika memasang paket secara manual di server baru, atur terlebih dahulu port yang diperlukan seperti pada bagian 4. Jalankan dari terminal interaktif root.

```bash
/usr/sbin/firewall404-activate
```

Perintah ini meminta password admin dua kali, membuat jurnal kosong dan database, lalu menjalankan serta mengaktifkan kedua layanan saat boot. Untuk SSH di port khusus pada instalasi baru, gunakan `--ssh-port 2222` dengan port yang sesuai jika daftar port belum diatur. Jangan menjalankan aktivasi pertama untuk migrasi Node.

Jika aktivasi terputus, cek kedua file di bawah. Ketika hanya satu ada, hentikan dan telusuri penyebabnya. Pada instalasi yang pernah dipakai, pulihkan pasangan dari satu cadangan. Untuk instalasi baru yang gagal saat pembuatan akun setelah jurnal kosong dibuat, perbaiki penyebabnya dan gunakan langkah reset password di bagian 5. Setelah memverifikasi jurnal serta port SSH, jalankan `/usr/sbin/firewall404-activate --resume` dari console untuk mengaktifkan data yang tersimpan. Jangan menghapus file untuk memaksa instalasi ulang.

```bash
stat /var/lib/firewall404/firewall404.db /var/lib/firewall404d/rules.json
```

## 4. Konfigurasi dan aktivasi

Jika perlu mengubah layanan aktif, selesaikan transaksi pending dan gunakan console cadangan. Edit `/etc/firewall404/firewall404.env` sebagai root. Gunakan satu variabel per baris. Jangan jalankan file tersebut sebagai skrip. Contoh untuk tunnel SSH dan port SSH tambahan 2222

```ini
FIREWALL404_HOST=127.0.0.1
FIREWALL404_PORT=8080
FIREWALL404_COOKIE_SECURE=0
FIREWALL404_PROTECTED_PORTS=2222
```

- Sesuaikan daftar port TCP yang dilindungi sebelum daemon dimulai, termasuk reverse proxy dan SSH socket activation. Port 22 dan 8080 selalu mendapat pengecualian di rule panel. Kebijakan firewall lain tetap berlaku.
- Untuk produksi dengan reverse proxy HTTPS gunakan `FIREWALL404_COOKIE_SECURE=1`, pertahankan Host, tambahkan port HTTPS ke daftar port terlindungi dan isi `FIREWALL404_TRUSTED_PROXY` hanya jika proxy tepercaya menambahkan alamat klien pada sisi kanan X-Forwarded-For. Aplikasi sendiri melayani HTTP.
- Untuk tes LAN terisolasi, bind ke alamat IP privat VM dan gunakan `COOKIE_SECURE` dengan prefiks lengkap dan nilai 0. HTTP tanpa tunnel mengirim password, kode dan cookie tanpa enkripsi. Hindari cara ini pada jaringan produksi.
- Gunakan port aplikasi di atas 1023. Jangan masukkan spasi, ekspansi shell atau perintah ke file env. Jika menggunakan HTTPS, periksa TLS dan akses pengguna sebelum mengaktifkan rule yang membatasi akses.

```bash
chown root:root /etc/firewall404/firewall404.env
chmod 0600 /etc/firewall404/firewall404.env
systemctl daemon-reload
systemctl cat firewall404d.service firewall404.service
systemd-analyze verify /usr/lib/systemd/system/firewall404d.service /usr/lib/systemd/system/firewall404.service
systemctl restart firewall404d.service
runuser -u firewall404 -- /usr/bin/firewall404ctl status
systemctl restart firewall404.service
systemctl is-active firewall404d.service firewall404.service
```

Jika memakai tunnel, jalankan dari komputer dengan browser

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 operator@IP_SERVER
```

Buka `http://127.0.0.1:18080`. Pada instalasi baru, gunakan akun `admin`. Pada migrasi, gunakan akun dan faktor lama. Uji koneksi SSH baru dan login web sebelum mengaktifkan layanan saat boot.

```bash
systemctl enable firewall404d.service firewall404.service
```

## 5. Pemeriksaan dan perawatan

```bash
systemctl status --no-pager firewall404d firewall404
journalctl -b -u firewall404d -u firewall404 --no-pager -n 100
stat -c '%U:%G %a %n' /run/firewall404/control.sock
runuser -u firewall404 -- /usr/bin/firewall404ctl status
nft -a list ruleset
```

Socket harus berizin 0660 milik root dan grup firewall404. Daemon mengirim READY setelah memulihkan jurnal. systemd memantau proses dengan watchdog. Tenggat konfirmasi firewall tetap 60 detik. Jika daemon mati, pemulihan transaksi terjadi saat proses dimulai kembali. Jangan menjalankan daemon manual secara bersamaan.

Baca [aturan dan batas editor](rules.md). Setelah mengubah port, restart daemon dan web dari console. Jika login kembali ke halaman masuk, periksa transport HTTPS, flag Secure, Host proxy dan jam server. Jika terdapat konflik revisi, hentikan perubahan dan periksa pasangan jurnal serta database. Jangan menyamakan nomor revisi secara manual.

Reset password lokal mempertahankan faktor kedua dan mencabut seluruh sesi pengguna. Perintah passwd membuat admin baru jika nama belum ada. Periksa username sebelum menjalankan.

```bash
systemctl stop firewall404.service
read -rs -p 'Password baru ' pw
printf '\n'
printf '%s\n' "$pw" | runuser -u firewall404 -- /usr/bin/firewall404 passwd admin
unset pw
systemctl start firewall404.service
```

## 6. Migrasi dari Node

**Sebelum memulai**, buat snapshot mesin yang dapat dipulihkan, selesaikan perubahan pending, hentikan aktivitas admin lain dan siapkan console lokal. Paket vendor dapat berdampingan dengan unit lama di /etc selama layanan baru belum diaktifkan.

```bash
/usr/sbin/firewall404-migrate -plan
/usr/sbin/firewall404-migrate -retire-check
```

Periksa daftar file. Jika unit atau sudoers telah dikustomisasi, pemeriksaan akan menolak peralihan. Tinjau secara manual dan pertahankan konfigurasi admin. Jangan memaksa penghapusan. Saat sudah siap menghentikan layanan lama, jalankan

```bash
/usr/sbin/firewall404-migrate -retire
```

Perintah itu menghentikan penulis web sebelum watchdog, menonaktifkan unit yang dikenali dan memindahkan file unit serta sudoers bawaan ke `/etc/firewall404/retired` dengan direktori 0700. Sumber asli, akun lama dan database asal tetap disimpan. Jika langkah pengarsipan gagal, alat mencoba mengembalikan file dan status layanan. Jika impor selanjutnya gagal, gunakan snapshot mesin untuk kembali ke versi sebelumnya.

Buat salinan offline konsisten seperti dijelaskan di [panduan migrasi](migration.md). Sertakan file WAL, SHM dan jurnal bila ada. Gunakan lokasi privat yang hanya dapat ditulis root. Ganti `/mnt/snapshot` dengan direktori snapshot yang sudah disiapkan. Jangan memasukkan root sistem aktif sebagai sumber.

```bash
set -euo pipefail
umask 077
snapshot=/mnt/snapshot
work=$(mktemp -d /root/firewall404-import.XXXXXXXX)
out="$work/result"
/usr/sbin/firewall404-migrate -source "$snapshot" -check
/usr/sbin/firewall404-migrate -source "$snapshot" -out "$out"
test ! -e /var/lib/firewall404/firewall404.db
test ! -e /var/lib/firewall404d/rules.json
install -m 0600 -o firewall404 -g firewall404 "$out/web/firewall404.db" /var/lib/firewall404/firewall404.db
install -m 0600 -o root -g root "$out/daemon/rules.json" /var/lib/firewall404d/rules.json
cp -p /etc/firewall404/firewall404.env "$work/package.env"
install -m 0600 -o root -g root "$out/config/firewall404.env" /etc/firewall404/firewall404.env
```

Bandingkan jumlah user, 2FA, recovery code, rule, alias dan audit. Sesi web lama sengaja dicabut. Periksa konfigurasi host, proxy dan port. Jika ada file `config/99-firewall404.conf`, tinjau hasil konversi sysctl. Untuk mengganti file sumber, cocokkan path dari `-plan`, simpan file lama yang sudah dikenali di luar direktori sysctl, lalu pasang hasil konversi yang telah ditinjau dengan mode 0644 ke `/etc/sysctl.d/99-firewall404.conf`. Jangan menerapkan ulang semua sysctl pada server aktif.

Periksa `nft -a list ruleset` dari console. Jika terdapat objek lama bertanda milik panel dan snapshot berisi rule aktif, lakukan peralihan satu kali berikut sebelum menjalankan bagian 4. Unit transient ini membaca port terlindungi yang sama dengan layanan final.

```bash
systemd-run --unit=firewall404-cutover --wait --collect --pty \
  --property=EnvironmentFile=/etc/firewall404/firewall404.env \
  /usr/sbin/firewall404d -cutover
```

Uji koneksi SSH baru dan layanan yang diteruskan. Ketik `KEEP` dalam 60 detik hanya setelah pengujian berhasil. Konfirmasi menghapus tabel dan chain lama yang lolos pemeriksaan kepemilikan. Timeout atau penolakan mengembalikan aturan lama. Jika ditolak, hentikan migrasi dan pulihkan snapshot. Bila server bersih tanpa objek lama, lewati cutover. Objek tanpa penanda atau konflik dengan rule pihak lain perlu pemeriksaan manual. Jangan melakukan flush. Lanjutkan dengan bagian 4 dan 5 setelah peralihan berhasil.

## 7. Upgrade Go dan rollback

Untuk upgrade dengan jeda layanan terencana, simpan konfigurasi, SQLite dan jurnal dalam satu cadangan. Selesaikan perubahan pending. Hentikan web lebih dulu lalu daemon, termasuk instance manual dari tahap sebelumnya. Jangan menjalankan ulang `-init`, `passwd` atau migrator pada data Go yang sudah ada.

```bash
systemctl stop firewall404.service
systemctl stop firewall404d.service
umask 077
backup=$(mktemp -d /root/firewall404-backup.XXXXXXXX)
mkdir "$backup/data" "$backup/config"
cp -a /var/lib/firewall404 /var/lib/firewall404d "$backup/data/"
if test -d /etc/firewall404; then cp -a /etc/firewall404 "$backup/config/"; fi
```

Jika layanan masih berjalan manual, hentikan dari console tempat proses dimulai sebagai pengganti kedua perintah stop. Simpan salinan konfigurasi terpisah dari direktori data. Instal paket baru sesuai bagian 2. Jika menggunakan `install.sh` saat daemon berhenti, installer akan meminta verifikasi sebelum `firewall404-activate --resume`. Periksa perubahan konfigurasi dan `.rpmnew` atau `.dpkg-dist`. Unit memakai path absolut /usr, sedangkan binary uji manual di /usr/local dapat mendahului versi baru di PATH. Jalankan bagian 4 dan 5 kembali.

Jika upgrade gagal, hentikan kedua layanan, pulihkan snapshot seluruh mesin atau pasangan binary, konfigurasi, database dan jurnal dari cadangan konsisten. Periksa rule kernel melalui console sebelum mengaktifkan layanan. Jangan menghapus salah satu jurnal untuk melewati validasi.

Untuk uninstall, selesaikan transaksi dan jalankan `systemctl disable --now firewall404.service firewall404d.service` sebelum menghapus paket dengan APT atau DNF. Penghentian layanan tidak menghapus rule stabil dari kernel. Arsipkan data dan periksa kebijakan firewall host secara terpisah. Hook preremove hanya menghentikan unit vendor ketika paket dihapus. Hook upgrade tidak mematikan layanan. Salin konfigurasi sebelum menghapus paket secara manual. Skrip `uninstall.sh` di repo menyimpan salinannya secara otomatis.
