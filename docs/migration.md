# Uji migrasi Firewall 404 di VM Linux

## Batas tahap 1

Gunakan VM percobaan atau salinan disk yang terisolasi. Mode impor offline mengimpor data ke direktori baru. Tidak ada perintah sistem, perubahan firewall aktif, instalasi akun, penerapan sysctl, atau penghentian layanan. Uji daemon Go dijelaskan dalam [panduan tahap 2](daemon.md). Lanjutkan ke [uji web tahap 3](web.md) pada VM setelah verifikasi hasil.

`-plan` menampilkan nama sumber dan tujuan, termasuk kedua generasi nama unit, dua keluarga tabel nftables, chain lama serta kedua slot chain bergantian. Ini daftar kandidat statis. Kepemilikan wajib diverifikasi saat peralihan. Instalasi awal dapat memiliki chain tanpa penanda. Jangan menghapus tabel atau chain berdasarkan nama saja.

## 1. Siapkan binary

Ekstrak arsip sumber, masuk ke direktori proyek dan jalankan sebagai pengguna biasa.

```bash
set -eu
umask 077
go version
go mod download
go mod verify
go test -count=1 -v ./...
go vet ./...
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/firewall404-migrate ./cmd/firewall404-migrate
bin/firewall404-migrate -plan
```

Untuk VM x86-64, alternatifnya gunakan binary Linux yang disertakan terpisah. Periksa SHA-256 terlebih dahulu lalu salin ke `bin/firewall404-migrate` dengan mode 0755. Binary migrasi dapat digunakan tanpa runtime Go. Gunakan arsip sumber lengkap bila ingin menjalankan unit test.

## 2. Siapkan snapshot

1. Di panel lama, selesaikan atau batalkan semua perubahan yang masih menunggu. Hindari jadwal perubahan selama pengambilan salinan.
2. Gunakan snapshot VM yang sudah dimatikan secara bersih atau salinan konsisten dari filesystem lama. Simpan cadangan asli terpisah. Gunakan salinan kerja offline dengan akses terbatas. Arahkan `-source` ke direktori teratas salinan yang berisi `var/lib` dan `etc`. Jangan gunakan root server aktif.
3. Pertahankan path relatif sesuai hasil `-plan`. Jika database dinyatakan oleh opsi DB di file env lama, salin juga path itu relatif terhadap root snapshot. Sertakan file WAL dan SHM yang ada bersama database. [Dokumentasi SQLite tentang WAL](https://sqlite.org/wal.html#the_wal_file) menjelaskan mengapa WAL perlu ikut disalin.
4. Berkas konfigurasi env dan sysctl bersifat opsional. Jika env tidak ada, nilai awal adalah loopback, port 8080 dan cookie Secure. Jika env ada, migrator mempertahankan host, port, proxy terpercaya, port terlindungi dan kebijakan cookie yang dikenali. Tinjau kembali penggunaan cookie tanpa HTTPS sebelum produksi. Nilai yang tidak didukung menghentikan impor agar tidak diam-diam hilang.

Untuk data uji tanpa instalasi lama, unit test membuat sendiri database sementara. Jangan mengunggah snapshot ke Git atau menempelkan rahasia 2FA ke laporan.

## 3. Periksa dan impor

Contoh ini mengasumsikan salinan kerja tersedia di `/mnt/snapshot`. Direktori tujuan harus baru dan berada di luar snapshot. Jalankan dengan akun yang dapat membaca seluruh salinan dan menulis hasil ke lokasi pribadi.

```bash
set -eu
umask 077
snapshot=/mnt/snapshot
work=$(mktemp -d)
out="$work/result"
bin/firewall404-migrate -source "$snapshot" -check
bin/firewall404-migrate -source "$snapshot" -out "$out"
printf 'Hasil tersimpan di %s\n' "$out"
```

Mode `-check` menjalankan impor di direktori sementara yang dihapus setelah pemeriksaan. Laporan menampilkan jumlah rule, akun, 2FA, recovery code, alias, audit dan revisi tanpa mengeluarkan kredensial. Hanya mode `-out` yang menerbitkan hasil.

| Hasil | Isi |
|---|---|
| `web/firewall404.db` | SQLite v5, rule aktif dan nonaktif, alias, prioritas, jadwal, akun, pengaturan, audit dan riwayat undo |
| `daemon/rules.json` | Rule enabled dalam urutan prioritas, grup dan ID, dengan alias terurai dan revisi yang sama dengan SQLite. Waktu mulai dan kedaluwarsa tetap disertakan |
| `config/firewall404.env` | Opsi jaringan panel yang dikenali dengan awalan `FIREWALL404_` |
| `config/99-firewall404.conf` | Hanya jika konfigurasi forwarding lama dikenali. Nilai penerimaan RA dipertahankan |

Database sumber dibuka untuk baca saja. Skema awal IPv4 dan skema hingga v4 diimpor ke tabel baru. Rule DNAT lama tanpa alamat tujuan tetapi memiliki port lokal menjadi redirect. Pengguna yang sudah ada sebelum dukungan role memperoleh role admin seperti pada aplikasi asal. Hash bcrypt, secret Base32, status 2FA, langkah anti-replay dan hash recovery code dipertahankan. Sesi dan proses aktivasi 2FA yang belum selesai tidak diteruskan. Binding TOTP yang sudah aktif tetap menggunakan secret lama.

Migrator memeriksa integritas, foreign key, jumlah dan urutan rule, revisi serta isi jurnal. Jika tidak ada jurnal, impor hanya diizinkan untuk instalasi tanpa rule enabled dan tanpa revisi tersimpan selain revisi awal. Jurnal tanpa revisi mendapat ID deterministik dari rule. Selesaikan perbedaan di instalasi lama sebelum mengambil ulang snapshot. Jangan menghapus jurnal untuk melewati pemeriksaan.

## 4. Verifikasi hasil

Perintah berikut membutuhkan Python 3 dengan SQLite dan hanya membaca hasil. Jangan mencetak kolom password, TOTP atau recovery code.

```bash
python3 - "$out" <<'PY'
import json, pathlib, sqlite3, sys
out = pathlib.Path(sys.argv[1])
db = sqlite3.connect((out / "web/firewall404.db").as_uri() + "?mode=ro", uri=True)
fw = json.loads((out / "daemon/rules.json").read_text())
assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
assert not db.execute("PRAGMA foreign_key_check").fetchall()
assert db.execute("PRAGMA user_version").fetchone() == (5,)
assert db.execute("SELECT value FROM meta WHERE key='fw_revision'").fetchone()[0] == fw["revision"]
ids = [r[0] for r in db.execute("SELECT id FROM rules WHERE enabled=1 ORDER BY priority,grp,id")]
assert ids == [r["id"] for r in fw["rules"]]
assert db.execute("SELECT count(*) FROM sessions").fetchone() == (0,)
print("OK", len(ids), "enabled rules")
PY
if bin/firewall404-migrate -source "$snapshot" -out "$out"; then
  echo "ERROR destination overwritten"
  exit 1
fi
```

Bandingkan jumlah akun, rule dan 2FA dengan instalasi asal. Percobaan impor kedua ke tujuan yang sama harus ditolak. Direktori kerja dibuat privat dan hasil dipublikasikan melalui rename sesudah transaksi SQLite dan penulisan file selesai. Ini hanya menjamin penerbitan hasil offline. Konsistensi firewall aktif dan database ketika beralih versi memerlukan integrasi daemon dan koordinator SQLite.

Simpan hasil secara aman. Mode impor offline selesai. Untuk migrasi layanan dan cutover, ikuti [panduan deploy](deploy.md). Mode `-retire` merupakan operasi terpisah pada host Linux.
