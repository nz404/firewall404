# Firewall 404 · Uji web dan autentikasi

Gunakan VM Linux amd64 baru yang bisa dibuang dan memiliki akses console. Buat snapshot lebih dahulu. Pengujian menyentuh firewall, akun sistem dan direktori data di VM. Jangan menjalankannya di server yang sedang melayani pengguna. Gunakan kredensial uji dan pastikan waktu VM serta ponsel selaras.

## Siapkan binary

Dari direktori arsip binary yang telah diekstrak, jalankan `sha256sum -c SHA256SUMS`. Lewati build jika semua binary cocok.

Untuk membangun dari ZIP source, buka direktori proyek dengan Go 1.26+ dan jalankan sebagai user biasa. ZIP menyertakan tes lokal yang diabaikan Git.

```bash
set -eu
go mod download
go mod verify
go test -count=1 ./...
go vet ./...
mkdir -p bin
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go vet ./...
go build -trimpath -o bin/firewall404 ./cmd/firewall404
go build -trimpath -o bin/firewall404d ./cmd/firewall404d
go build -trimpath -o bin/firewall404ctl ./cmd/firewall404ctl
go build -trimpath -o bin/firewall404-migrate ./cmd/firewall404-migrate
go test -c -trimpath -o bin/vm.test ./test
```

## Siapkan VM Debian

Dari console root di direktori hasil ekstraksi atau build, jalankan perintah ini satu kali. Gunakan VM tanpa instalasi panel. Pastikan kedua versi iptables menampilkan `nf_tables`. Gunakan snapshot sesudah persiapan ini sebagai titik awal terpisah untuk setiap skenario.

```bash
set -eu
apt-get update
apt-get install -y nftables iptables iproute2 util-linux curl
iptables --version
ip6tables --version
getent passwd firewall404 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin firewall404
install -o root -g root -m 0755 bin/firewall404d /usr/local/sbin/firewall404d
install -o root -g root -m 0755 bin/firewall404 /usr/local/bin/firewall404
install -o root -g root -m 0755 bin/firewall404ctl /usr/local/bin/firewall404ctl
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

## Skenario A · Uji otomatis

Jalankan dari console root. Network namespace terpisah mengisolasi rule uji. Direktori data tetap memakai filesystem VM. Tes menolak state, direktori web atau socket yang sudah ada.

```bash
unshare --net --mount --propagation private env \
  FIREWALL404_DISPOSABLE_VM=yes FIREWALL404_WEB_VM=yes \
  ./bin/vm.test -test.run '^TestWebVM$' -test.v -test.timeout=300s
```

Tes menjalankan daemon root dan web sebagai user `firewall404`. Tes memeriksa login, penolakan tanpa CSRF, aktivasi TOTP, recovery code, preview, perubahan filter dual-stack, konfirmasi dan pembatalan. Tes juga mencakup edit rule kernel, konflik port, forwarding, serta pemulihan setelah daemon dihentikan paksa. Tunggu setidaknya 62 detik untuk pengujian rollback. Hasil yang diharapkan adalah `PASS` dan `admin_test retained`. Pulihkan snapshot sebelum skenario lain. [Tes daemon](daemon.md) dijalankan terpisah.

## Skenario B · Coba lewat browser

Gunakan snapshot bersih setelah persiapan. Di console root pertama, gunakan Bash. `-init` hanya untuk instalasi kosong.

```bash
set -eu
test ! -e /var/lib/firewall404
test ! -e /var/lib/firewall404d/rules.json
install -d -o firewall404 -g firewall404 -m 0700 /var/lib/firewall404
/usr/local/sbin/firewall404d -init
read -rs -p 'Password admin uji (minimal 12 karakter, maksimal 72 byte) ' pw
printf '\n'
printf '%s\n' "$pw" | runuser -u firewall404 -- /usr/local/bin/firewall404 passwd admin
unset pw
/usr/local/sbin/firewall404d
```

Di console root kedua jalankan web di loopback. Web menolak UID 0 dan port yang belum dilindungi daemon.

```bash
runuser -u firewall404 -- env FIREWALL404_COOKIE_SECURE=0 /usr/local/bin/firewall404
```

Di console ketiga periksa respons dan identitas proses.

```bash
curl -I http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/api/me
ps -o user,pid,comm -C firewall404 -C firewall404d
runuser -u firewall404 -- /usr/local/bin/firewall404ctl status
```

Halaman utama harus mengembalikan 200 dan API identitas tanpa sesi harus mengembalikan 401. Pada komputer dengan browser, buka tunnel melalui akun SSH VM yang sudah ada. Ganti `operator@IP_VM`.

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 operator@IP_VM
```

Buka `http://127.0.0.1:18080`. Masuk sebagai `admin` dengan password uji. Pada Pengaturan, aktifkan 2FA, simpan delapan kode pemulihan dan uji login dengan kode baru. Coba sesi viewer di browser lain. Pastikan viewer tidak bisa mengubah firewall atau melihat akun lain. Uji preview dengan template Web di VM kosong. Sesudah menerapkan, uji koneksi baru sebelum mengonfirmasi dari sesi yang sama. Coba hapus rule lalu biarkan tenggat habis. Muat ulang panel dan periksa audit.

Untuk tes HTTP langsung dari satu segmen yang benar-benar terisolasi, gunakan perintah berikut sebagai pengganti proses web loopback. Ganti alamat contoh dengan IP VM. HTTP mengirim password, kode dan cookie tanpa enkripsi. Gunakan akun uji sementara. Utamakan tunnel SSH atau HTTPS.

```bash
runuser -u firewall404 -- env FIREWALL404_HOST=192.0.2.10 FIREWALL404_COOKIE_SECURE=0 /usr/local/bin/firewall404
```

## Skenario C · Database dari versi sebelumnya

1. Gunakan salinan VM dan ikuti [migrasi offline](migration.md). Hentikan penulis lama di salinan VM sebelum mengambil snapshot konsisten. Simpan nilai `out` dari hasil migrasi. Periksa jumlah akun dan rule.
2. Pasang binary seperti pada persiapan. Gunakan direktori tujuan kosong. Jangan menjalankan `-init` atau `passwd`. Dengan console root dan `out` yang benar, pasang pasangan dari ekspor yang sama.

```bash
set -eu
test -s "$out/web/firewall404.db"
test -s "$out/daemon/rules.json"
test ! -e /var/lib/firewall404/firewall404.db
test ! -e /var/lib/firewall404d/rules.json
install -d -o firewall404 -g firewall404 -m 0700 /var/lib/firewall404
install -d -o root -g root -m 0700 /var/lib/firewall404d
install -o firewall404 -g firewall404 -m 0600 "$out/web/firewall404.db" /var/lib/firewall404/firewall404.db
install -o root -g root -m 0600 "$out/daemon/rules.json" /var/lib/firewall404d/rules.json
```

3. Jika ada objek lama yang dikelola panel, ikuti [peralihan daemon](daemon.md#peralihan-dari-instalasi-lama) dahulu. Jangan menghapus objek untuk melewati penolakan. Pada VM bersih jalankan daemon biasa. Jalankan web seperti skenario B.
4. Masuk ulang dengan akun dan faktor lama. Sesi web sebelumnya sengaja tidak diimpor. Cocokkan role, rule aktif dan nonaktif, alias dan riwayat audit. Jika revisi berbeda, pertahankan kedua file untuk diagnosis dan kembali ke snapshot. Jangan menyamakan nomor revisi secara manual.

## Operasional web

- Binary web memuat HTML, CSS dan JavaScript lewat `go:embed`. Perubahan frontend memerlukan build Go ulang. Tidak perlu Node.js untuk menjalankan panel.
- `FIREWALL404_HOST` default `127.0.0.1`. `FIREWALL404_PORT` default `8080` dan harus sama pada kedua proses. Masukkan port SSH khusus dan port publik reverse proxy ke `FIREWALL404_PROTECTED_PORTS` di daemon.
- Web menyediakan HTTP. Untuk HTTPS, terminasi TLS di reverse proxy dan pertahankan header Host. Cookie Secure aktif secara default. Atur `FIREWALL404_TRUSTED_PROXY` hanya ke satu IP proxy tepercaya yang menulis alamat klien di ujung kanan X-Forwarded-For. Jangan mempercayai header dari klien langsung.
- Hentikan web sebelum pemulihan password lokal. `passwd USER` membuat admin jika nama belum ada. Untuk akun yang sudah ada, perintah mempertahankan role dan 2FA serta mencabut seluruh sesi akun.
- Hash bcrypt kompatibel dengan versi lama. QR TOTP dibuat lokal menggunakan `github.com/pquerna/otp`. Secret pendaftaran sementara berlaku 10 menit. Simpan file database dan snapshot secara privat karena memuat secret TOTP. Kode pemulihan hanya disimpan sebagai hash.
- Hanya admin dapat melakukan perubahan jaringan dengan password ulang. Backup JSON memuat rule dan alias. Backup ini tidak memuat akun, password, secret atau sesi. Web menolak backup ketika ada perubahan yang belum dikonfirmasi.
- SQLite menyimpan proposal sebelum RPC dan tetap menyimpan rule stabil sampai konfirmasi. Jika koneksi terputus, daemon mengendalikan tenggat 60 detik. Web melakukan rekonsiliasi saat mulai, sebelum operasi jaringan dan secara berkala. Audit `firewall.discard` berarti proposal tidak disimpan, termasuk saat dibatalkan, gagal, atau melewati tenggat.
- Lihat [panduan tahap 4](rules.md) untuk cakupan editor Linux, forwarding dan pemeriksaan konflik. Untuk instalasi systemd, lihat [panduan deploy](deploy.md).
