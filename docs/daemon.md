# Firewall 404 · Daemon Linux

Pengujian mandiri ini memakai daemon root, klien Unix socket dan koordinator transaksi SQLite. Gunakan VM percobaan dengan akses console. Web lama tidak kompatibel dengan protokol baru. Untuk deploy paket ikuti [panduan deploy](deploy.md).

## Uji cepat dari source lengkap

Di mesin build dengan Go 1.26 atau lebih baru, ekstrak ZIP source dan buka direktori proyek.

```bash
set -eu
go mod download
go mod verify
go test -count=1 ./...
go vet ./...
mkdir -p bin
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go build -trimpath -o bin/firewall404d ./cmd/firewall404d
go build -trimpath -o bin/firewall404ctl ./cmd/firewall404ctl
go build -trimpath -o bin/firewall404-migrate ./cmd/firewall404-migrate
go test -c -trimpath -o bin/vm.test ./test
```

Unit test ada di arsip lengkap. File test lokal diabaikan oleh Git. Pengujian kernel hanya berjalan dengan variabel opt-in pada VM khusus. Jika memakai arsip binary Linux amd64, ekstrak dan jalankan `sha256sum -c SHA256SUMS` dari dalam direktorinya. Direktori `bin/` sudah berisi hasil build di atas.

## Uji integrasi pada VM baru

Pilih VM Debian x86-64 kosong yang dapat dibuang, tanpa panel lama, data pribadi atau workload lain. Ambil snapshot VM. Gunakan console root di VM dan tutup akses jaringan luar setelah dependensi terpasang. Jangan jalankan pada server aktif. Pengujian membuat state lokal, interface virtual, listener TCP serta rule dan policy uji di dalam namespace jaringan khusus. Sesudah pengujian kembalikan snapshot VM.

```bash
set -eu
apt-get update
apt-get install -y nftables iptables iproute2 util-linux
iptables --version
ip6tables --version
test -x /usr/sbin/nft
test -x /usr/sbin/iptables-nft-save
test -x /usr/sbin/ip6tables-nft-save
getent passwd firewall404 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin firewall404
install -o root -g root -m 0755 bin/firewall404d /usr/local/sbin/firewall404d
install -o root -g root -m 0755 bin/firewall404ctl /usr/local/bin/firewall404ctl
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unshare --net --mount --propagation private env FIREWALL404_DISPOSABLE_VM=yes ./bin/vm.test -test.v -test.timeout=180s
```

Kedua utilitas iptables harus memakai `nf_tables`. Kernel perlu mendukung IPv6, veth, network namespaces, conntrack, NAT serta modul nft untuk fib, limit, connlimit dan logging. Periksa `nf_log_syslog` jika kernel menolak ekspresi log. Uji menggunakan port 22, 8080, 2222, 8888 dan 50000–50003 serta UDP 51234 di namespace uji.

Hasil yang diharapkan mencakup `PASS peer credentials`, `PASS UDP SNAT and MASQUERADE on IPv4 and IPv6`, `PASS IPv4 and IPv6 management, INPUT, DNAT, redirect and counters`, `PASS iptables-nft switch and cancel`, `PASS restart with unconfirmed transaction`, `PASS unattended 60-second rollback and foreign rules` dan `PASS`. Subtes pembantu TestPeer akan terlihat SKIP pada proses induk. Proses anak yang menjalankan probe dibuat dengan network namespace berbeda.

## Menjalankan daemon sendiri di VM bersih

Gunakan snapshot kosong lagi. Pasang binary dan akun seperti di atas. Untuk instalasi kosong, jalankan dari console root VM.

```bash
firewall404d -init
FIREWALL404_PORT=8080 FIREWALL404_PROTECTED_PORTS=2222,443 firewall404d
```

`-init` membuat jurnal kosong satu kali dan menolak menimpa file. Jangan gunakan untuk database hasil migrasi. Variabel lingkungan di atas merupakan contoh. Sesuaikan dengan port SSH, panel dan proxy yang sebenarnya. Jangan menjalankan file env melalui shell. Untuk uji gunakan nilai yang telah ditinjau. Unit systemd dari paket membaca env secara langsung.

Dari console root VM kedua, periksa socket lalu jalankan klien dengan identitas akun web.

```bash
stat -c '%U %G %a %n' /run/firewall404/control.sock
runuser -u firewall404 -- firewall404ctl status
runuser -u firewall404 -- firewall404ctl counters
```

Socket harus dimiliki root dengan grup primer akun web dan mode 0660. Direktori induk menggunakan mode 0750. Daemon dan klien memeriksa [SO_PEERCRED](https://man7.org/linux/man-pages/man7/unix.7.html). Hanya UID dan GID web yang sesuai diterima. Web tidak memerlukan sudoers, akses ke jurnal root, atau akses ke binary nft.

### Protokol

Satu objek JSON per koneksi diakhiri newline, maksimum 4 MiB. Aksi yang diizinkan adalah `status`, `counters`, `live`, `preview`, `apply`, `confirm` dan `cancel`. Isi rule mengikuti [policy.Rule](../internal/policy/rule.go). Daemon menerima rule enabled dengan alias yang sudah diuraikan. Daemon memvalidasi kembali family, IP, CIDR, interface, port, protokol, limit, jadwal, duplikasi ID dan biaya ekspansi. Input yang berupa perintah, field tidak dikenal, field duplikat atau nilai null ditolak.

Untuk melihat preview pada VM yang baru diinisialisasi, kirim satu baris berikut. Ganti base sesuai nilai revision dari status jika berbeda.

```bash
runuser -u firewall404 -- firewall404ctl <<'JSON'
{"op":"preview","base":"00000000000000000000000000000000","config":{"format":1,"revision":"11111111111111111111111111111111","backend":"nft","rules":[{"id":1,"family":"both","type":"filter","chain":"input","proto":"tcp","dport":"50001","action":"drop","priority":10}]}}
JSON
```

Operasi `live` membaca chain dan rule aktif. Untuk perubahan tunggal dari panel, `apply` mengirim `base`, `next` dan salah satu dari `action.edit` atau `action.forward`. Daemon menolak kombinasi aksi itu dengan `config`. Penanganan tenggat, restart dan batas editor dijelaskan dalam [panduan tahap 4](rules.md).

Preview tidak mengubah kernel. Apply memakai bentuk yang sama. Konfirmasi dan pembatalan memerlukan base yang sama serta field next yang identik dengan pending. Gunakan revisi acak 32 digit heksadesimal baru setiap kali. Jangan menjalankan mutasi langsung dengan CLI pada instalasi yang terhubung ke web karena CLI diagnostik tidak mengubah database web.

## Semantik keamanan dan pemulihan

- Kernel menerima satu batch [nft](https://manpages.debian.org/trixie/nftables/nft.8.en.html) untuk IPv4 dan IPv6. Daemon menjalankan binary absolut dengan argumen tetap tanpa shell. Batch diperiksa dengan mode check dan dibuat ulang dari inventaris kedua sebelum dikirim. Jangan menjalankan pengelola lain secara bersamaan pada objek milik panel.
- Backend `nft` membuat tabel khusus. Backend `iptables` menggunakan chain khusus pada tabel kompatibel iptables-nft dan menambahkan jump ke parent yang sesuai. Ekspresi nft lanjutan mungkin hanya terlihat lengkap lewat `nft -a list ruleset`. Backend `auto` memilih mode kompatibel jika policy FORWARD yang dikenali adalah DROP. iptables-legacy tidak didukung.
- Daemon tidak melakukan flush. Rule yang kepemilikannya tidak dapat dibuktikan menggagalkan penggantian objek. Urutan mengikuti priority dan urutan masukan saat priority sama. Counter rule berlaku hingga penggantian batch berikutnya.
- Perlindungan TCP 22, 8080, port panel, port tambahan dan listener SSH yang terdeteksi di /proc saat startup mendahului rule INPUT dan DNAT milik panel. ICMPv6 diterima pada filter milik panel. Kebijakan eksternal tetap berlaku. Tambahkan port khusus, termasuk socket activation, bastion dan reverse proxy ke FIREWALL404_PROTECTED_PORTS. Restart daemon setelah mengganti port. Uji koneksi manajemen baru sebelum konfirmasi.
- Daemon menyimpan snapshot stabil dan kandidat ke jurnal privat root sebelum apply. Tanpa konfirmasi selama 60 detik daemon mengembalikan snapshot stabil. Deadline menggunakan waktu monotonik serta jam sistem. SIGTERM membatalkan transaksi tertunda. Setelah crash, pemulihan berjalan saat daemon dimulai kembali. Tanpa supervisor, proses yang mati tidak dapat melakukan rollback selama belum dihidupkan. Paket tahap 5 menyediakan watchdog systemd.
- Koordinator [internal/transition](../internal/transition) menulis kandidat pemulihan di SQLite sebelum memanggil daemon. Perubahan database yang sudah dikonfirmasi diterapkan lewat callback SQL deterministik. Panggil Sync saat startup, sesudah kegagalan komunikasi dan sebelum melayani status baru. Jika terjadi crash di antara dua penyimpanan, revisi daemon menentukan hasil rekonsiliasi. Ini dua sistem terpisah. Jika penyimpanan gagal, jurnal tetap diperlukan sampai pemulihan berhasil. Integrasi callback ke rute web ada di tahap 3.

## Peralihan dari instalasi lama

Baca [panduan migrasi offline](migration.md) terlebih dahulu. Hanya gunakan salinan VM, tanpa transaksi tertunda dan saat layanan lama tidak lagi mengubah firewall. Pastikan snapshot cocok dengan konfigurasi aktif dan ada akses console. Salin hasil `daemon/rules.json` ke `/var/lib/firewall404d/rules.json` dengan pemilik root, mode 0600 dan direktori privat 0700. Jangan gunakan `-init` pada hasil migrasi.

Gunakan `firewall404d -cutover` dari console root untuk peralihan satu kali ketika masih ada objek lama bertanda dan snapshot mempunyai rule aktif. Daemon memasang return sementara pada chain lama yang tervalidasi dan menerapkan rule baru dalam satu batch. Uji akses dari koneksi baru, lalu ketik `KEEP` dalam 60 detik untuk menghapus objek lama yang lolos pemeriksaan. Input lain, EOF, atau timeout membatalkan peralihan. Setelah interupsi paksa, jalankan daemon lagi untuk memulihkan peralihan yang tertunda. Jika peralihan dibatalkan, lanjutkan memakai versi lama. Jika berhasil, jalankan daemon biasa dengan pengaturan port yang sama.

Objek lama tanpa penanda tidak dihapus otomatis. Pemeriksaan komentar xtables memakai varian baca-saja iptables-nft-save jika nft hanya melaporkan match xt. Jangan hapus rule asing, modifikasi penanda atau melakukan flush untuk melewati penolakan. Tahap ini tidak menghapus unit, akun, atau data lama. Pembersihan unit dan peralihan layanan ada di [panduan deploy](deploy.md).
