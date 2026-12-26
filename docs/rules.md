# Firewall 404 · Rule Linux dan Settings

Tahap 4 memakai skema SQLite v5 dan format snapshot 1. Gunakan VM terisolasi dengan console cadangan. Untuk paket dan layanan tahap 5, baca [panduan deploy](deploy.md).

## Peralihan dari tahap 3 di VM

1. Catat port SSH, panel, reverse proxy dan nilai environment kedua proses. Pastikan hasil `firewall404ctl status` dari akun `firewall404` tidak berisi `pending`. Selesaikan konfirmasi atau batalkan terlebih dahulu.
2. Hentikan web, kemudian daemon dari console masing-masing dengan Ctrl+C. Tunggu proses keluar. Buat snapshot disk VM yang mencakup `/var/lib/firewall404` dan `/var/lib/firewall404d`. Jangan menjalankan dua versi sekaligus.
3. Ekstrak arsip tahap 4 dan jalankan `sha256sum -c SHA256SUMS`. Ganti ketiga binary dengan perintah `install` di [panduan web](web.md#siapkan-vm-debian). Pertahankan database, jurnal dan pemilik file. Jangan jalankan `-init`, `passwd` atau migrator untuk data tahap 3.
4. Jalankan daemon terlebih dahulu, kemudian web dengan port dan akun yang sama. Contoh untuk VM dengan port standar ada di bawah. Jika akun SSH memakai port lain, atur `FIREWALL404_PROTECTED_PORTS` di daemon sebelum mulai. Gunakan [panduan migrasi](migration.md) dan skenario C di [panduan web](web.md) untuk instalasi Node.
5. Periksa revisi dan rule aktif. Untuk kembali ke tahap 3, pulihkan snapshot pasangan data dan binary dengan kedua proses berhenti. Jurnal baru dapat berisi preferensi forwarding serta data pemulihan yang tidak dikenali daemon tahap 3.

```bash
# Console root pertama
/usr/local/sbin/firewall404d
```

```bash
# Console root kedua, HTTP loopback untuk tunnel SSH
runuser -u firewall404 -- env FIREWALL404_COOKIE_SECURE=0 /usr/local/bin/firewall404
```

```bash
# Console root ketiga
runuser -u firewall404 -- /usr/local/bin/firewall404ctl status
printf '%s\n' '{"op":"live"}' | runuser -u firewall404 -- /usr/local/bin/firewall404ctl
nft -a -n list ruleset
iptables-nft -L INPUT -n -v --line-numbers
ip6tables-nft -L FORWARD -n -v --line-numbers
```

## Mengelola rule

- **Rule panel** tersimpan di SQLite. Gunakan template atau editor untuk membuat rule IPv4, IPv6 atau keduanya. Pilih alias IP dan port, prioritas, jadwal, logging, rate atau batas koneksi sesuai jenis rule. Nomor prioritas lebih kecil diproses lebih awal. Tombol naik dan turun menyusun ulang prioritas dalam kelipatan 10. Buka preview, periksa perubahan, lalu masukkan ulang password.
- **Rule Linux** dibaca langsung dari `nf_tables`, termasuk rule yang dibuat lewat `iptables-nft` dan `ip6tables-nft`. Pilih chain atau cari port, IP dan komentar. Nomor mengikuti posisi di chain saat dibaca, termasuk saat difilter. Nomor bukan identitas permanen. Gunakan Muat ulang untuk mengambil kondisi terkini. `iptables-legacy` memakai backend terpisah yang tidak didukung.
- **Ubah** hanya tersedia untuk tabel `ip` atau `ip6`, satu pembanding port tujuan TCP/UDP, counter anonim opsional, tanpa komentar dan tanpa syarat tambahan. INPUT serta FORWARD di tabel filter mendukung ACCEPT dan DROP. PREROUTING di tabel nat mendukung DNAT ke alamat dan port tunggal. Chain khusus, jump, set, rule bertanda dan rule kompleks hanya bisa dilihat. Jangan mengedit rule yang dikelola aplikasi lain. Linux tidak selalu menyimpan identitas pembuat rule.
- **Validasi ulang** mencocokkan identitas tabel dan chain, handle rule, jenis ekspresi serta nilai awal, tanpa bergantung pada hit counter. Daemon memeriksa ulang sebelum penggantian satu rule. Perubahan paralel di luar panel tetap mungkin terjadi antara pemeriksaan terakhir dan penulisan. Hindari dua penulis untuk rule yang sama.
- **Konfirmasi** harus dilakukan oleh sesi admin yang sama. Uji sesi SSH baru dan buka panel dari koneksi baru sebelum memilih Pertahankan. Jika koneksi hilang, jangan mengonfirmasi. Watchdog memulihkan perubahan tertunda setelah 60 detik. Saat daemon mati, pemulihan berjalan ketika daemon mulai kembali. Untuk rule eksternal, pemulihan hanya menyentuh kandidat yang masih cocok pada boot yang sama.
- **Persistensi** untuk edit Rule Linux hanya selama rule masih ada di kernel. Reload oleh pengelola lain atau reboot dapat menghilangkan perubahan. Undo dan backup JSON mencakup rule dan alias panel. Perubahan eksternal dan forwarding tidak mengganti riwayat undo panel.
- **Konflik** dilaporkan sebagai peringatan. Pemeriksaan membandingkan rule panel yang aktif atau terjadwal berdasarkan jenis chain, family, protokol, interface, rentang port, sumber dan waktu. Pemeriksaan listener membandingkan NAT masuk dengan socket TCP LISTEN atau UDP yang terikat di namespace web. Socket wildcard IPv6 dapat memicu peringatan IPv4. Peringatan tidak memodelkan semua kondisi rule eksternal, namespace lain atau alamat bind. Daftar dibatasi 100 peringatan. Counter kernel dapat berubah atau mulai kembali dari nol saat rule dibuat ulang.

## Pengaturan jaringan dan keamanan

Di **Pengaturan → Jaringan**, periksa status aktual IPv4 dan IPv6 lalu aktifkan forwarding hanya jika diperlukan. Tombol Permanenkan menyimpan pilihan untuk diterapkan ulang saat daemon dimulai. Panel tidak menonaktifkan forwarding yang telah diaktifkan administrator. Untuk IPv6, interface yang menerima Router Advertisement dengan `accept_ra=1` saat forwarding mati diubah menjadi `2` terlebih dahulu. Nilai eksplisit `0` dipertahankan. Lihat [dokumentasi kernel Linux](https://docs.kernel.org/networking/ip-sysctl.html).

Perubahan firewall memakai transaksi nft. Linux tidak menyediakan transaksi atomik lintas sysctl, SQLite dan nft. Aktivasi forwarding adalah operasi terpisah. Daemon menyimpan nilai awal di jurnal privat, memeriksa hasil tulis dan memulihkan pengaturan saat batal, gagal atau kedaluwarsa. Pastikan tidak ada pengelola lain yang menulis sysctl atau mengganti interface selama percobaan. Pemulihan nilai sysctl tidak menjamin koneksi yang sudah terputus akan tersambung kembali.

Port SSH dan panel mendapat pengecualian di rule panel. Kebijakan aplikasi lain tetap berlaku. Daemon mengenali listener SSH saat mulai. Atur port khusus secara eksplisit jika menggunakan socket activation atau reverse proxy. Perubahan backend, rule, forwarding dan pengaturan keamanan memerlukan password ulang. Viewer tidak dapat membuka API Rule Linux ataupun mengubah firewall.

## Pengujian

Gunakan source lengkap untuk menjalankan tes lokal tanpa root.

```bash
go mod verify
go test -count=1 ./...
go vet ./...
GOOS=linux CGO_ENABLED=0 go vet ./...
```

Untuk binary Linux amd64, ikuti [persiapan VM Debian](web.md#siapkan-vm-debian). Jalankan setiap skenario dari snapshot bersih yang berbeda. Namespace jaringan tidak mengisolasi file database dan jurnal.

```bash
# VM A setelah persiapan, console root
unshare --net --mount --propagation private env \
  FIREWALL404_DISPOSABLE_VM=yes FIREWALL404_WEB_VM=yes \
  ./bin/vm.test -test.run '^TestWebVM$' -test.v -test.timeout=300s
```

```bash
# VM B setelah persiapan, console root
unshare --net --mount --propagation private env \
  FIREWALL404_DISPOSABLE_VM=yes \
  ./bin/vm.test -test.run '^TestDaemonVM$' -test.v -test.timeout=240s
```

VM A memeriksa urutan INPUT, penolakan port manajemen dan revisi usang, DNAT IPv6, status forwarding, pemulihan saat daemon dihentikan paksa, listener lokal serta rollback tanpa konfirmasi. VM B menguji trafik NAT dual-stack, kedua mode backend dan perlindungan objek admin. Tunggu hasil `PASS`. Pulihkan snapshot VM setelah tes.
