# Panduan Integrasi Sandbox Dinamis (CAPEv2 / Cuckoo Sandbox)

Sandbox dinamis menjalankan attachment mencurigakan di VM terisolasi dan
mengamati perilakunya (network call, file dropped, proses yang dibuat,
registry change, dll) — berbeda dengan YARA/oletools yang analisa statis
(cuma baca isi file tanpa dieksekusi).

**Ini bukan fitur yang bisa langsung "nyala" di app ini** — sandbox butuh
infrastruktur terpisah (server/VM sendiri) karena harus benar-benar
menjalankan file yang berpotensi malware secara aman.

## Kenapa harus infrastruktur terpisah?

- Sandbox butuh VM/hypervisor sendiri (VirtualBox/KVM) untuk jadi "kelinci
  percobaan" tempat file dieksekusi
- Kalau dijalankan di server yang sama dengan app analisa ini, ada risiko
  malware "kabur" dari sandbox dan menginfeksi server produksi
- Setup & maintenance sandbox itu sendiri adalah project terpisah yang
  cukup besar

## Opsi Sandbox Open-Source

| Sandbox | Catatan |
|---|---|
| **CAPEv2** | Fork aktif dari Cuckoo, lebih modern, direkomendasikan untuk mulai |
| **Cuckoo Sandbox** | Project original, development sudah tidak seaktif CAPEv2 |

## Langkah Setup (ringkasan tingkat tinggi)

1. **Siapkan server/VM khusus** (terpisah dari server app ini) — idealnya
   bare metal atau VM dengan nested virtualization aktif
2. **Install hypervisor** (VirtualBox atau KVM) di server tersebut
3. **Install CAPEv2** mengikuti dokumentasi resminya:
   https://github.com/kevoreilly/CAPEv2
4. **Siapkan guest VM** (Windows biasanya, karena attachment phishing
   umumnya menyasar Windows) sebagai "kelinci percobaan", install agent
   CAPEv2 di dalamnya, lalu snapshot VM di kondisi bersih
5. **Jalankan CAPEv2 REST API server** (`apiv2`) — defaultnya di port 8000
6. **Isolasi jaringan** VM sandbox dari network produksi (penting!) —
   biasanya pakai jaringan terpisah/NAT khusus supaya kalau ada malware
   yang mencoba menyebar, tidak kena server/jaringan lain

## Menghubungkan ke App Ini

Setelah CAPEv2 jalan dan reachable, di file `.env` app ini:

```
SANDBOX_ENABLED=True
SANDBOX_BASE_URL=http://ip-server-sandbox:8000
SANDBOX_API_KEY=api-key-capev2-kamu
```

Modul `analyzer/integrations/sandbox.py` sudah berisi fungsi:

- `submit_file(filename, data)` — kirim attachment ke sandbox untuk dianalisa
- `get_task_status(task_id)` — cek status task (pending/running/reported)
- `get_report(task_id)` — ambil hasil analisa lengkap (JSON)
- `submit_and_wait(...)` — helper submit + polling sampai selesai (dipakai
  di background job, JANGAN dipanggil langsung di request Flask karena
  bisa blocking lama, analisa dinamis biasanya makan waktu 1-5 menit)

## Contoh Pemakaian (di background job / worker, bukan di request Flask)

```python
from analyzer.integrations import sandbox

if sandbox.is_enabled():
    report = sandbox.submit_and_wait(
        filename="invoice.docm",
        data=raw_bytes,
        poll_interval=10,
        timeout=300,
    )
    # report berisi behavior analysis lengkap: network, processes,
    # dropped files, signature yang match, dst.
```

## Kenapa Tidak Langsung di Request Flask?

Analisa dinamis makan waktu 1-5 menit (VM harus boot, file dieksekusi,
behavior direkam, VM di-reset). Kalau dipanggil sinkron di route
`/analyze`, request akan timeout / user nunggu lama banget.

Rekomendasi arsitektur kalau mau pakai sandbox dinamis:
1. User upload file → app langsung kasih hasil analisa statis (yang
   sudah ada: header, IOC, YARA, oletools)
2. Attachment yang mencurigakan (misal ada macro atau match YARA)
   di-submit ke sandbox secara **async** (pakai Celery/RQ sebagai job
   queue, atau minimal thread terpisah)
3. Simpan `task_id` di database, kasih tombol "Cek status sandbox" atau
   polling otomatis di halaman detail hasil analisa
4. Setelah report sandbox selesai, update history dengan hasil dinamis

Implementasi job queue (Celery/RQ) ini scope tersendiri yang belum masuk
di v2 ini — kalau kamu mau lanjut ke situ, kabari saya nanti.
